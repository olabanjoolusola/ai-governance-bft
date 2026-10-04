FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY coordinator ./coordinator
COPY validator ./validator
COPY shared ./shared
COPY tests ./tests
COPY policies ./policies
COPY evidence ./evidence

RUN mkdir -p /app/data /app/results

EXPOSE 8000

CMD ["python", "-m", "validator.app"]
