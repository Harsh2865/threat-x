# One image, several roles. The enclave, the ledger nodes and the dashboard all
# run the same code with different entrypoints, so building them separately
# would mean three chances for the demo image to drift from the tested one.
FROM python:3.13-slim

# libgomp is LightGBM's OpenMP runtime. Without it the model tier fails to
# import and the system silently degrades to rules only, which is exactly the
# failure that is hardest to notice on stage.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md ./
COPY threatx ./threatx
COPY eval ./eval
COPY bench ./bench
COPY synth ./synth
COPY diodesim ./diodesim
COPY config ./config

RUN pip install --no-cache-dir -e ".[ml,ledger,api,synth]"

# Nothing here needs root. The enclave's whole argument is that it cannot act
# on the network it watches, and running as root would undercut that before a
# single guard is installed.
RUN useradd --create-home --uid 10001 threatx \
 && mkdir -p /app/data /app/alerts /app/ledger /app/keys /app/models \
 && chown -R threatx:threatx /app
USER threatx

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "-m", "threatx.cli"]
CMD ["--help"]
