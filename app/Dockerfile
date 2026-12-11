FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py advisories.json ./
COPY plugins ./plugins

# 教材用に足した関連対策：アプリを root 以外で動かす
RUN useradd --system --uid 10001 --no-create-home labapp
USER 10001

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
