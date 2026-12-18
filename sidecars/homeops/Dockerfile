FROM python:3.13-alpine3.22
# openssh-client: containers on another machine are reached over SSH with a forced-command key (see homeops.py).
# OpenSSH refuses to run for a uid without a passwd entry, so uid 1000 gets one.
RUN apk add --no-cache openssh-client && adduser -D -H -u 1000 homeops
COPY homeops.py /app/homeops.py
USER 1000:1000
CMD ["python", "-u", "/app/homeops.py"]
