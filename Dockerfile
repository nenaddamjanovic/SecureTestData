FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN useradd --uid 10001 --create-home appuser
COPY --chown=10001:10001 . /app
USER 10001
EXPOSE 5000
CMD ["python", "docker_entrypoint.py"]
