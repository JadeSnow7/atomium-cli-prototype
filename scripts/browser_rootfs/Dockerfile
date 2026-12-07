FROM python@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
COPY tools-arm64.lock.json check_tools.py install_tools.py /tmp/
RUN python3 /tmp/install_tools.py \
    && /usr/bin/python3 /tmp/check_tools.py /tmp/tools-arm64.lock.json \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["/usr/bin/python3", "/build/build.py"]
