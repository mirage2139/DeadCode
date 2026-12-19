# Optional local demo only. Never expose the API beyond loopback.
FROM python:3.12-slim
WORKDIR /demo
COPY main.py .
COPY shop ./shop
USER 65534
CMD ["python", "main.py"]
