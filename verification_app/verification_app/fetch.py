import logging

from kubernetes.client import CoreV1Api
from kubernetes.client.models import V1PodList
from kubernetes.stream import stream

from verification_app.kubernetes import k8s_client

logger = logging.getLogger(__name__)

NODE_SELECTOR = "kubernetes.azure.com/security-type=ConfidentialVM"
POD_LABEL_SELECTOR = "name=guest-attest"


def fetch_reports() -> list[str]:
    api_instance = k8s_client()
    guest_attest_pods = get_guest_attest_pods(api_instance)

    reports: list[str] = []
    for pod in guest_attest_pods.items:
        logger.info(
            "guest-attest pod %s on node node %s found in namespace %s",
            pod.spec.node_name,
            pod.metadata.name,
            pod.metadata.namespace,
        )
        report = fetch_report(api_instance, pod)
        logger.debug("Attestation report\n%s", report)
        reports.append(report)

    return reports


def fetch_report(api_instance, pod: str) -> str:
    exec_command = ["/bin/sh", "-c", "cat /result.jwt"]
    return stream(
        api_instance.connect_get_namespaced_pod_exec,
        pod.metadata.name,
        pod.metadata.namespace,
        command=exec_command,
        stdout=True,
        stdin=False,
        stderr=False,
        tty=False,
    )


def get_guest_attest_pods(api_instance: CoreV1Api) -> V1PodList:
    return api_instance.list_pod_for_all_namespaces(label_selector=POD_LABEL_SELECTOR, watch=False)
