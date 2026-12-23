"""Generate reproducible TCP/HTTP/UDP exercises with the ns-3 stack."""
import argparse
from pathlib import Path
import yaml
from wireshark_exercise_generator.ns3_backend import generate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-f','--flow-spec-file',default='examples/exercise_specification.yaml')
    parser.add_argument('-o','--out-filename',default='exercise',help='Output file prefix')
    parser.add_argument('--seed',type=int,help='Override the YAML seed')
    parser.add_argument('--ns3-runner',help='Path to the compiled ns-3 backend')
    args = parser.parse_args()
    if not args.out_filename or Path(args.out_filename).name != args.out_filename:
        parser.error('--out-filename must be a filename prefix, without directories')
    try:
        with open(args.flow_spec_file) as stream:
            config = yaml.safe_load(stream)
        generate(config,args.out_filename,args.seed,args.ns3_runner)
    except (ValueError,KeyError,TypeError,RuntimeError,OSError) as error:
        parser.exit(1,f'Error: {error}\n')


if __name__ == '__main__':
    main()
