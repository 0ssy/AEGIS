FROM python:3.13-slim
LABEL io.aegis.managed=true io.aegis.component=ingress-relay-image io.aegis.image-version=1
WORKDIR /opt/aegis
COPY relay.py /opt/aegis/relay.py
USER 65534:65534
ENTRYPOINT ["python", "-B", "/opt/aegis/relay.py"]
