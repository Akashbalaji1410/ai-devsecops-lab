FROM python:3.12-slim AS scanner-binaries
COPY bin/ /verified-bin/
RUN install -d /installed \
    && install -m 0755 /verified-bin/gitleaks /verified-bin/trivy /installed/ \
    && for tool in osv-scanner syft actionlint grype hadolint; do \
        if [ -f "/verified-bin/$tool" ]; then install -m 0755 "/verified-bin/$tool" /installed/; fi; \
    done

FROM python:3.12-slim
WORKDIR /app
RUN groupadd -r scanner && useradd --no-log-init -r -g scanner -m scanner
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY --from=scanner-binaries /installed/ /usr/local/bin/
COPY scanner_worker /app/scanner_worker
RUN mkdir -p /home/scanner/.cache/trivy && chown -R scanner:scanner /home/scanner
USER scanner
ENV HOME=/home/scanner
ENV TRIVY_CACHE_DIR=/home/scanner/.cache/trivy
EXPOSE 8080
CMD ["uvicorn","scanner_worker.app:app","--host","0.0.0.0","--port","8080","--workers","1","--no-access-log"]
