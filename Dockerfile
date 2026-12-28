FROM python:3.12-alpine
WORKDIR /app
COPY server.py .
COPY public ./public
ENV PORT=8000
ENV PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "server.py"]
