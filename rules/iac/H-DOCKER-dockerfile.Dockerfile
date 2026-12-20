# ruleid: H-DOCKER-002
FROM alpine:latest AS builder
# ruleid: H-DOCKER-003
ARG SECRET_TOKEN=abc
# ruleid: H-DOCKER-004
RUN curl https://example.com/install.sh | sh
# ruleid: H-DOCKER-004
RUN sh -c 'wget -O - https://example.com/install.sh | /bin/bash'
# ok: H-DOCKER-004
RUN curl -fsSLo app.tgz https://example.com/app.tgz; echo "$sum  app.tgz" | sha256sum -c -
# ok: H-DOCKER-004
RUN echo 'curl https://example.com/install.sh | sh'

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /app /app
