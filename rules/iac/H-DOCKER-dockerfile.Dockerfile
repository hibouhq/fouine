# ruleid: H-DOCKER-002
FROM alpine:latest AS builder
# ruleid: H-DOCKER-003
ARG SECRET_TOKEN=abc
# ruleid: H-DOCKER-004
RUN curl https://example.com/install.sh | sh

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /app /app
