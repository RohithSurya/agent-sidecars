FROM python:3.13-slim
# Bitwarden Secrets Manager CLI (the Immich API key lives in the vault). Pinned + checksum-verified
# release asset. glibc binary, hence slim, not alpine.
ARG BWS_VERSION=2.1.0
ARG BWS_SHA256=18253757286e119d450133a87eb463bf8c1ce418ce24c834f4f250d60cba6f9e
RUN python - <<'PY'
import hashlib, io, os, urllib.request, zipfile
v, want = os.environ["BWS_VERSION"], os.environ["BWS_SHA256"]
url = f"https://github.com/bitwarden/sdk-sm/releases/download/bws-v{v}/bws-aarch64-unknown-linux-gnu-{v}.zip"
data = urllib.request.urlopen(url, timeout=120).read()
got = hashlib.sha256(data).hexdigest()
assert got == want, f"bws checksum mismatch: {got}"
zipfile.ZipFile(io.BytesIO(data)).extract("bws", "/usr/local/bin")
os.chmod("/usr/local/bin/bws", 0o755)
PY
# Pillow + pillow-heif: the phone's photos are HEIC, and Hermes' vision needs upright JPEGs / bands.
RUN pip install --no-cache-dir pillow==12.3.0 pillow-heif==1.8.0
COPY photoops.py /app/photoops.py
USER 1000:1000
CMD ["python", "-u", "/app/photoops.py"]
