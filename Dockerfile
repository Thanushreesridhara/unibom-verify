# UniBOM-Verify as a container.
#   docker build -t unibom-verify .
#   docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/examples/dev-0001:/bundle:ro" \
#       unibom-verify verify /bundle --advisories /opt/unibom/advisories.json --format sarif
# The bundle is only read; nothing in it is executed, and no network access is needed.
# --user lets the container read files that only their owner may read, which unpacked firmware often contains.
FROM python:3.12-slim

WORKDIR /opt/unibom
COPY requirements.txt pyproject.toml README.md LICENSE ./
COPY unibom ./unibom
# -c: install only what the verifier needs, at the versions pinned in requirements.txt
RUN pip install --no-cache-dir -c requirements.txt .
COPY bench/advisories.json ./advisories.json

RUN useradd --create-home --uid 10001 unibom
USER unibom
ENTRYPOINT ["unibom"]
CMD ["--help"]
