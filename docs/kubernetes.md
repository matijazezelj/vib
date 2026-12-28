# Kubernetes

VIB can also scan the images of the pods running in one Kubernetes cluster. It lists the pods with `kubectl get pods`, using a kubeconfig you mount, and scans each image from its registry. Nothing is installed in the cluster. It is off until `K8S_KUBECONFIG` is set.

## Setup

### 1. Create a read-only ServiceAccount

VIB needs one permission: `list` on pods. Do not give it your admin kubeconfig.

```yaml
# vib-reader.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: vib
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: vib-reader
  namespace: vib
---
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata:
  name: vib-reader-token
  namespace: vib
  annotations:
    kubernetes.io/service-account.name: vib-reader
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: vib-pod-lister
rules:
  - apiGroups: [""]
    resources: [pods]
    verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: vib-pod-lister
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: vib-pod-lister
subjects:
  - kind: ServiceAccount
    name: vib-reader
    namespace: vib
```

Listing pods also shows their specs, including any plain-text environment variables. To limit VIB to some namespaces, replace the ClusterRoleBinding with a RoleBinding to the same ClusterRole in each of them, and list them in `K8S_NAMESPACES`.

### 2. Write its kubeconfig

Run this from the VIB directory with your own admin access. `SERVER` must be an address the scanner container can reach: `127.0.0.1` is the container itself.

```bash
kubectl apply -f vib-reader.yaml

SERVER=https://my-cluster.example:6443
kubectl -n vib get secret vib-reader-token -o jsonpath='{.data.ca\.crt}' | base64 -d > vib-ca.crt
TOKEN=$(kubectl -n vib get secret vib-reader-token -o jsonpath='{.data.token}' | base64 -d)

(umask 077; touch vib-kubeconfig)
kubectl --kubeconfig=vib-kubeconfig config set-cluster vib --server="$SERVER" --certificate-authority=vib-ca.crt --embed-certs
kubectl --kubeconfig=vib-kubeconfig config set-credentials vib-reader --token="$TOKEN"
kubectl --kubeconfig=vib-kubeconfig config set-context vib --cluster=vib --user=vib-reader
kubectl --kubeconfig=vib-kubeconfig config use-context vib
rm vib-ca.crt
```

This token does not expire. Delete the `vib-reader-token` Secret to revoke it.

### 3. Mount it

Uncomment the kubeconfig volume in `docker-compose.yml`, then set in `.env`:

```env
K8S_KUBECONFIG=/etc/vib/kubeconfig
K8S_CLUSTER_NAME=prod
```

| Variable | Default | Description |
|----------|---------|-------------|
| `K8S_KUBECONFIG` | — | Path of the kubeconfig inside the scanner container; empty turns Kubernetes scanning off |
| `K8S_CONTEXT` | current context | Context to use |
| `K8S_NAMESPACES` | all | Namespaces to list, comma-separated |
| `K8S_PLATFORM` | `linux/amd64` | Platform of the nodes, as `os/arch`; set it to `linux/arm64` for ARM nodes |
| `K8S_CLUSTER_NAME` | `kubernetes` | The cluster's `host` label; must differ from every Docker host name (`local`, `docker` or the `DOCKER_HOSTS` names) and from `additional` |

The scanner refuses to start if the file, the context, a namespace name or the label is not usable. It does not contact the cluster for that check.

## What is scanned

- Containers of pods in phase `Running`, including init and ephemeral containers, if they are running or have run.
- The digest the node reports for each container, so a tag that has moved since does not change the result. The `image` label keeps the name from the pod spec.
- If one name runs as several digests, for example during a rollout of `:latest`, each is reported as `name@sha256:...`.
- If the node reports no registry digest (an image imported by hand, for example), the image is scanned by name, and the log says so.

If the cluster, or one of `K8S_NAMESPACES`, cannot be listed, the images that were found are still scanned, and nothing is cleared: the others keep their last values. A successful answer with no pods means the images are gone, so their counts go to 0. Kubernetes gives that same answer for a namespace that does not exist, so check the log for `No running pods in namespace` after changing `K8S_NAMESPACES`.

## Limits

- **Cloud logins (EKS, GKE, AKS).** Kubeconfigs that log in with an exec plugin (`aws`, `gke-gcloud-auth-plugin`, `kubelogin`) do not work, because those programs are not in the image. The scanner stops at startup and names the plugin. Use the ServiceAccount above.
- **Files next to the kubeconfig.** Certificates or tokens referenced by path are not mounted. `kubectl config view --minify --flatten` embeds certificates.
- **Private registries.** `imagePullSecrets` are not read, and neither are the nodes' own registry credentials. Trivy does use a Docker config with inline `auth` entries: mount one at `/root/.docker/config.json`. Credential helpers do not work, and a config with `credsStore` makes every registry scan fail, public images included. An image that cannot be pulled shows up under failed scans.
- **Architecture.** VIB cannot see what the nodes run, because that needs more than `list` on pods. For a multi-platform image it scans the variant in `K8S_PLATFORM`, or the default variant, with a warning, if the image does not have that one. In a cluster that mixes architectures, some images are therefore scanned for the wrong one.
- **One cluster** per scanner.
