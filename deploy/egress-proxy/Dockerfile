FROM python:3.12-slim
WORKDIR /opt/aegis-egress
COPY control_plane/egress_proxy.py /opt/aegis-egress/egress_proxy.py
USER 65532:65532
EXPOSE 3128
ENTRYPOINT ["python", "/opt/aegis-egress/egress_proxy.py"]
