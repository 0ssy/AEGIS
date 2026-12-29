FROM python:3.13-slim
LABEL io.aegis.managed=true io.aegis.component=egress-proxy-image io.aegis.image-version=1
WORKDIR /opt/aegis-egress
COPY control_plane/egress_proxy.py /opt/aegis-egress/egress_proxy.py
USER 65532:65532
EXPOSE 3128
ENTRYPOINT ["python", "/opt/aegis-egress/egress_proxy.py"]
