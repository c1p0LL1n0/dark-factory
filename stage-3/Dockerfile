# The Exposure stage-3 service is pure Python (stdlib only): no dependencies to
# vendor, so there is nothing to install at build time and no outbound network is
# needed at build or run time. Copy the source and run it.
FROM python:3.12-alpine
WORKDIR /app
COPY domain.py versions.py store.py service.py dashboard.py app.py ./
ENV PORT=8080
EXPOSE 8080
CMD ["python", "-u", "app.py"]