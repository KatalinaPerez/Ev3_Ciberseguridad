FROM python:3.10-slim 
WORKDIR /app 
COPY requirements.txt . 
RUN pip install --no-cache-dir -r requirements.txt 
COPY . . 
EXPOSE 5000 
ENV DEBUG\_METRICS=1 
CMD ["python", "app.py"]