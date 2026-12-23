FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    USER=generator

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake ninja-build ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 generator \
    && mkdir /app \
    && chown generator:generator /app

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Cache the expensive ns-3 build independently of the Python application.
COPY --chown=generator:generator ns3/ ns3/
USER generator
RUN python ns3/build.py \
    && rm -rf .ns3/ns-3-dev-git-ns-3.44 .ns3/source.tar.gz

COPY --chown=generator:generator wireshark_exercise_generator/ wireshark_exercise_generator/
COPY --chown=generator:generator examples/ examples/
COPY --chown=generator:generator tests/ tests/

ENTRYPOINT ["python", "-m", "wireshark_exercise_generator.main_generator"]
CMD ["-f", "/inputs/examples/exercise_specification.yaml", "-o", "exercise"]
