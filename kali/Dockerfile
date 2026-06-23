FROM python:3.13-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    git gcc libffi-dev libssl-dev cargo \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/injector_common
COPY --from=injector_common ./ ./

WORKDIR /
RUN git clone https://github.com/OpenAEV-Platform/client-python

RUN pip3 install poetry==2.3.2 \
    && poetry config installer.re-resolve false \
    && poetry config virtualenvs.create false

ARG installdir=/opt/injector
ADD . ${installdir}
WORKDIR ${installdir}
RUN poetry install

FROM kalilinux/kali-rolling AS runner

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    kali-linux-headless \
    python3 python3-pip git \
    && rm -rf /var/lib/apt/lists/*

# Tools used by attack-library entries that kali-linux-headless does not pull
# in: enum4linux-ng and certipy-ad (certipy v5 -> ESC1-ESC16) are in the Kali
# repo.
RUN apt-get update && apt-get install -y --no-install-recommends \
    enum4linux-ng certipy-ad \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/injector_common
COPY --from=injector_common ./ ./

ARG installdir=/opt/injector
WORKDIR ${installdir}
COPY --from=builder ${installdir} ${installdir}
# Debian/Kali's system python3 resolves third-party packages from dist-packages,
# not site-packages (the layout the python:3.13-slim builder uses). Copy the
# builder's site-packages into dist-packages so `python3 -m kali...` and pyoaev
# are importable at runtime.
COPY --from=builder /usr/local/lib/python3.13/site-packages /usr/local/lib/python3.13/dist-packages

ARG PYOAEV_GIT_BRANCH_OVERRIDE
RUN if [ -n "${PYOAEV_GIT_BRANCH_OVERRIDE}" ] ; then \
        echo "Forcing specific version of client-python" && \
        pip install --break-system-packages pip3-autoremove && \
        pip-autoremove pyoaev -y && \
        pip install --break-system-packages git+https://github.com/OpenAEV-Platform/client-python@${PYOAEV_GIT_BRANCH_OVERRIDE} ; \
    fi

CMD ["python3", "-m", "kali.openaev_kali"]
