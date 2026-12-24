FROM python:3.12-slim
WORKDIR /opt/elrond
COPY elrond.py report_template.html ./
RUN useradd --create-home --uid 10001 elrond && mkdir /data && chown elrond /data
USER elrond
WORKDIR /data
ENTRYPOINT ["python3", "/opt/elrond/elrond.py"]
CMD ["--help"]
