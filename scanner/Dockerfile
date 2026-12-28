FROM python:3.15-alpine

ARG TRIVY_VERSION=0.70.0
ARG TARGETARCH

RUN apk add --no-cache curl ca-certificates docker-cli

# Trivy names its release assets by its own arch labels, not Docker's TARGETARCH.
# The sha256 sums are pinned for TRIVY_VERSION: bumping the version means updating them from
# that release's trivy_<version>_checksums.txt, or the build fails here.
RUN case "${TARGETARCH:-amd64}" in \
        amd64) trivy_arch=Linux-64bit; sha=8b4376d5d6befe5c24d503f10ff136d9e0c49f9127a4279fd110b727929a5aa9 ;; \
        arm64) trivy_arch=Linux-ARM64; sha=2f6bb988b553a1bbac6bdd1ce890f5e412439564e17522b88a4541b4f364fc8d ;; \
        arm)   trivy_arch=Linux-ARM;   sha=12537cc6bf3f45e28e0b6b8bea0382ec9fabb468e0c3372e376474d5002c2ffe ;; \
        *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    curl -sfL -o /tmp/trivy.tar.gz \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${trivy_arch}.tar.gz" && \
    echo "${sha}  /tmp/trivy.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy && \
    rm /tmp/trivy.tar.gz && \
    trivy --version

# Lists pods when K8S_KUBECONFIG is set. The sums are pinned for KUBECTL_VERSION like Trivy's, from
# https://dl.k8s.io/release/v<version>/bin/linux/<arch>/kubectl.sha256
ARG KUBECTL_VERSION=1.37.4
RUN case "${TARGETARCH:-amd64}" in \
        amd64) sha=dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8 ;; \
        arm64) sha=266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871 ;; \
        arm)   sha=876919e30c3cbce2fd3e9541c27601374c5c36579b242ab8ac3b8672e1e2a7b0 ;; \
        *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    curl -sfL -o /usr/local/bin/kubectl \
        "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${TARGETARCH:-amd64}/kubectl" && \
    echo "${sha}  /usr/local/bin/kubectl" | sha256sum -c - && \
    chmod +x /usr/local/bin/kubectl && \
    kubectl version --client

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./

# Pre-warm Trivy DB
RUN trivy image --download-db-only --quiet || true

CMD ["python", "scanner.py"]
