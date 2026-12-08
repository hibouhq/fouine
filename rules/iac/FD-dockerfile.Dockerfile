# ruleid: FD002
FROM alpine:latest AS builder
# ruleid: FD003
ARG SECRET_TOKEN=abc
# ruleid: FD004
RUN curl https://example.com/install.sh | sh

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /app /app
