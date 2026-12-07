import logging

from kubernetes.client import CoreV1Api
from kubernetes.client.models import V1PodList
from kubernetes.stream import stream

logger = logging.getLogger(__name__)

NODE_SELECTOR = "kubernetes.azure.com/security-type=ConfidentialVM"
POD_LABEL_SELECTOR = "name=guest-attest"

BODY_TAINT = {
    "spec": {
        "taints": {
            "key": "FailedAttestation",
            "effect": "NoSchedule"
        }
    }
}

BODY_REMOVE_TAINT = {
    "spec": {
        "taints": None
    }
}

def fetch_reports(api_client: CoreV1Api, pods: V1PodList) -> list[str]:
    reports: list[str] = []
    for pod in pods.items:
        logger.info(
            "guest-attest pod %s on node node %s found in namespace %s",
            pod.spec.node_name,
            pod.metadata.name,
            pod.metadata.namespace,
        )
        report = fetch_report(api_client, pod)
        logger.debug("Attestation report\n%s", report)
        reports.append(report)

    return reports


def fetch_report(api_client: CoreV1Api, pod: str) -> str:
    exec_command = ["/bin/sh", "-c", "cat /result.jwt"]
    return stream(
        api_client.connect_get_namespaced_pod_exec,
        pod.metadata.name,
        pod.metadata.namespace,
        command=exec_command,
        stdout=True,
        stdin=False,
        stderr=False,
        tty=False,
    )


def get_guest_attest_pods(api_client: CoreV1Api) -> V1PodList:
    return api_client.list_pod_for_all_namespaces(label_selector=POD_LABEL_SELECTOR, watch=False)


def taint(api_client: CoreV1Api, node: str) -> None:
    api_client.patch_node(node, BODY_TAINT)


def remove_taint(api_client: CoreV1Api, node: str) -> None:
    api_client.patch_node(node, BODY_REMOVE_TAINT)
