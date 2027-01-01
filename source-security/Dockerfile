FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY security_check.py .

USER 10001

CMD ["python", "security_check.py"]
