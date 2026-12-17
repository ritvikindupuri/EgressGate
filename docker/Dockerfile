FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md policy.example.yaml ./
COPY src ./src

RUN pip install --no-cache-dir . && useradd -u 1001 -m egressgate && chown -R egressgate:egressgate /app
USER 1001

EXPOSE 8080 8440
ENTRYPOINT ["egressgate"]
CMD ["serve", "--policy", "/app/policy.yaml", "--host", "0.0.0.0"]
