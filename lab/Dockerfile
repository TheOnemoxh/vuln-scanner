# Vulnlab: deliberately vulnerable. Run it only on a private network.
FROM python:3.13-slim
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.32" "python-multipart>=0.0.20" \
 && useradd --create-home --uid 10001 lab
WORKDIR /srv
COPY --chown=lab vulnlab ./lab/vulnlab
RUN touch lab/__init__.py
USER lab
EXPOSE 8000
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/')"
CMD ["uvicorn", "lab.vulnlab.app:app", "--host", "0.0.0.0", "--port", "8000"]
