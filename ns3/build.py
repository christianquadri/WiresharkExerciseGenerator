"""Build the pinned, local ns-3 backend (no system-wide installation)."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
VERSION = '3.44'
SHA256 = '9e61b1b015853dfbe9d5a48c194461b1562512170982de561bbb8da6523efe0f'
URL = f'https://codeload.github.com/nsnam/ns-3-dev-git/tar.gz/refs/tags/ns-{VERSION}'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, help='Existing ns-3.44 source tree (modified locally to advertise MSS)')
    args = parser.parse_args()
    local = ROOT / '.ns3'
    local.mkdir(exist_ok=True)
    source = args.source.resolve() if args.source else local / f'ns-3-dev-git-ns-{VERSION}'
    if not args.source and not source.exists():
        archive = local / 'source.tar.gz'
        urllib.request.urlretrieve(URL, archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
            raise RuntimeError('ns-3 source archive checksum mismatch')
        with tarfile.open(archive) as tar:
            tar.extractall(local, filter='data')
    if (source / 'VERSION').read_text().strip() != VERSION:
        raise RuntimeError(f'Expected ns-3 {VERSION}')
    # ns-3.44 implements TcpOptionMSS but does not emit it. Both endpoints in
    # our scenarios use the same configured MSS; advertise that value on SYN.
    tcp = source / 'src/internet/model/tcp-socket-base.cc'
    code = tcp.read_text()
    marker = '// WiresharkExerciseGenerator: advertise the configured symmetric MSS.'
    if marker not in code:
        anchor = 'TcpSocketBase::AddOptions(TcpHeader& header)\n{\n    NS_LOG_FUNCTION(this << header);'
        if anchor not in code:
            raise RuntimeError('Unexpected ns-3 source: cannot apply MSS announcement')
        code = '#include "tcp-option-rfc793.h"\n' + code
        code = code.replace(anchor, anchor + '''
    // WiresharkExerciseGenerator: advertise the configured symmetric MSS.
    if (header.GetFlags() & TcpHeader::SYN)
    {
        auto mss = CreateObject<TcpOptionMSS>();
        mss->SetMSS(m_tcb->m_segmentSize);
        header.AppendOption(mss);
    }
''', 1)
    # ns-3.44 Recv() frees buffer space without advertising the reopened window.
    # Slow application readers otherwise stall with a nonzero window < MSS.
    marker = '// WiresharkExerciseGenerator: advertise window reopened by application reads.'
    if marker not in code:
        anchor = 'Ptr<Packet> outPacket = m_tcb->m_rxBuffer->Extract(maxSize);\n    return outPacket;'
        if anchor not in code:
            raise RuntimeError('Unexpected ns-3 source: cannot apply receive-window update')
        code = code.replace(anchor, """Ptr<Packet> outPacket = m_tcb->m_rxBuffer->Extract(maxSize);
    // WiresharkExerciseGenerator: advertise window reopened by application reads.
    uint32_t free = m_tcb->m_rxBuffer->MaxRxSequence() - m_tcb->m_rxBuffer->NextRxSequence();
    uint32_t threshold = std::max(1u, std::min(m_tcb->m_segmentSize, GetRcvBufSize() / 2));
    if (outPacket && outPacket->GetSize() && m_state == ESTABLISHED && free >= m_advWnd + threshold)
    {
        SendEmptyPacket(TcpHeader::ACK);
    }
    return outPacket;""", 1)
    # A previous update may leave less than threshold to free. Announce as soon
    # as a full segment fits, even when the final read frees only a few bytes.
    code = code.replace(
        'if (outPacket && outPacket->GetSize() && m_state == ESTABLISHED && free >= m_advWnd + threshold)',
        '''uint32_t scale = 1u << m_rcvWindShift;
    uint32_t minimumWindow = ((m_tcb->m_segmentSize + scale - 1) / scale) * scale;
    bool segmentFits = m_advWnd < minimumWindow && free >= minimumWindow;
    if (outPacket && outPacket->GetSize() && m_state == ESTABLISHED &&
        (free >= m_advWnd + threshold || segmentFits))''', 1)
    # Keep automatic scaling by default; allow an explicit symmetric shift.
    marker = '// WiresharkExerciseGenerator: optional Window Scale shift.'
    if marker not in code:
        anchor = 'TcpSocketBase::CalculateWScale() const\n{\n    NS_LOG_FUNCTION(this);'
        if anchor not in code:
            raise RuntimeError('Unexpected ns-3 source: cannot configure Window Scale')
        code = ('#include "ns3/global-value.h"\n#include "ns3/integer.h"\n'
                'static ns3::GlobalValue g_exerciseWindowScale("ExerciseWindowScale", '
                '"Window Scale shift, -1 for automatic", ns3::IntegerValue(-1), '
                'ns3::MakeIntegerChecker<int32_t>(-1, 14));\n' + code)
        code = code.replace(anchor, anchor + """
    // WiresharkExerciseGenerator: optional Window Scale shift.
    IntegerValue configured;
    GlobalValue::GetValueByName("ExerciseWindowScale", configured);
    if (configured.Get() >= 0)
    {
        return static_cast<uint8_t>(configured.Get());
    }
""", 1)
    # RFC 5681: a changed advertised window is not a duplicate ACK.
    header = source / 'src/internet/model/tcp-socket-base.h'
    header_code = header.read_text()
    marker = '// WiresharkExerciseGenerator: distinguish window updates from duplicate ACKs.'
    if marker not in header_code:
        anchor = 'bool m_winScalingEnabled{true};'
        if anchor not in header_code:
            raise RuntimeError('Unexpected ns-3 socket header: cannot track advertised windows')
        header_code = header_code.replace(anchor, marker + '\n    uint16_t m_previousAckWindow{0};\n'
                                          '    bool m_ackWindowUnchanged{true};\n    ' + anchor, 1)
        header.write_text(header_code)
    if marker not in code:
        anchor = '    m_rxTrace(packet, tcpHeader, this);'
        if anchor not in code:
            raise RuntimeError('Unexpected ns-3 source: cannot classify window updates')
        code = code.replace(anchor, anchor + """

    // WiresharkExerciseGenerator: distinguish window updates from duplicate ACKs.
    if (tcpHeader.GetFlags() & TcpHeader::ACK)
    {
        m_ackWindowUnchanged = (tcpHeader.GetWindowSize() == m_previousAckWindow);
        m_previousAckWindow = tcpHeader.GetWindowSize();
    }
""", 1)
        anchor = 'ackNumber < m_tcb->m_highTxMark && !receivedData);'
        if code.count(anchor) != 1:
            raise RuntimeError('Unexpected ns-3 source: cannot correct duplicate ACK predicate')
        code = code.replace(anchor, 'ackNumber < m_tcb->m_highTxMark && !receivedData && m_ackWindowUnchanged);', 1)
        code = code.replace('reaching this code if SYN or FIN is set, and e) is not supported.',
                            'reaching this code if SYN or FIN is set; e) is checked below.')
    # Deliberate teaching model: constant RTO, including repeated timeouts.
    marker = '// WiresharkExerciseGenerator: fixed teaching RTO (no estimation or backoff).'
    if marker not in code:
        import re
        code, count = re.subn(
            r'm_rto\s*=\s*Max\(m_rtt->GetEstimate\(\) \+ Max\(m_clockGranularity, m_rtt->GetVariation\(\) \* 4\),\s*m_minRto\);',
            'm_rto = m_minRto;', code)
        if count != 3:
            raise RuntimeError('Unexpected ns-3 source: cannot replace adaptive RTO updates')
        old = 'int backoffCount = 0x1 << (m_synRetries - m_synCount);\n            m_rto = m_cnTimeout * backoffCount;'
        if old not in code:
            raise RuntimeError('Unexpected ns-3 source: cannot replace SYN backoff')
        code = code.replace(old, 'm_rto = m_minRto;', 1)
        old = 'Time doubledRto = m_rto + m_rto;\n    m_rto = Min(doubledRto, Time::FromDouble(60, Time::S));'
        if old not in code:
            raise RuntimeError('Unexpected ns-3 source: cannot replace data backoff')
        code = code.replace(old, marker + '\n    m_rto = m_minRto;', 1)
        old = 'Time lastRto = m_rtt->GetEstimate() + Max(m_clockGranularity, m_rtt->GetVariation() * 4);'
        if code.count(old) != 2:
            raise RuntimeError('Unexpected ns-3 source: cannot replace FIN timers')
        code = code.replace(old, 'Time lastRto = m_minRto;')
    # A queued application write is not outstanding TCP data (RFC 6298 5.2).
    marker = '// WiresharkExerciseGenerator: stop RTO when all transmitted data are acknowledged.'
    if marker not in code:
        old = 'if (m_txBuffer->Size() == 0 && m_state != FIN_WAIT_1 && m_state != CLOSING)'
        if code.count(old) != 1:
            raise RuntimeError('Unexpected ns-3 source: cannot correct RTO idle handling')
        code = code.replace(old, marker + '\n    if (m_txBuffer->HeadSequence() >= m_tcb->m_highTxMark && '
                            'm_state != FIN_WAIT_1 && m_state != CLOSING)', 1)
    tcp.write_text(code)
    cmake = shutil.which('cmake') or str(Path(sys.executable).parent / 'cmake')
    env = dict(os.environ, CCACHE_DISABLE='1', CCACHE_DIR=str(local / 'ccache'))
    env['PATH'] = str(Path(cmake).parent) + os.pathsep + env.get('PATH', '')
    prefix = local / 'install'
    def run(command, cwd=ROOT):
        subprocess.run([str(x) for x in command], cwd=cwd, env=env, check=True)
    run([sys.executable, source / 'ns3', 'configure', '--enable-modules=core,network,internet,point-to-point',
         '--disable-examples', '--disable-tests', '--disable-python-bindings',
         '--build-profile=release', f'--prefix={prefix}'], source)
    run([cmake, '--build', source / 'cmake-cache', '-j', min(os.cpu_count() or 2, 6)])
    run([cmake, '--install', source / 'cmake-cache'])
    run([cmake, '-S', ROOT / 'ns3', '-B', local / 'build', f'-DCMAKE_PREFIX_PATH={prefix}'])
    run([cmake, '--build', local / 'build', '-j', '2'])
    print(f'Backend ready: {local / "build/exercise-runner"}')


if __name__ == '__main__':
    main()
