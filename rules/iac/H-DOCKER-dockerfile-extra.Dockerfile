FROM alpine:3.20
ADD https://example.com/app.tar.gz /app/
RUN chmod 777 /app
EXPOSE 22
USER 65532
