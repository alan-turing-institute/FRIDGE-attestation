import logging

from kubernetes.client import CoreV1Api
from kubernetes.client.models import V1NodeList, V1PodList
from kubernetes.stream import stream

logger = logging.getLogger(__name__)

NODE_SELECTOR = "kubernetes.azure.com/security-type=ConfidentialVM"
POD_LABEL_SELECTOR = "name=guest-attest"

TAINT_KEY = "FailedAttestation"

TAINT_SPEC = {"key": TAINT_KEY, "effect": "NoSchedule"}


def get_cvm_nodes(api_instance: CoreV1Api) -> V1NodeList:
    return api_instance.list_node(label_selector=NODE_SELECTOR, watch=False)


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


def taint(api_client: CoreV1Api, node_name: str) -> None:
    logger.info("adding taint '%s' to node %s", TAINT_KEY, node_name)

    taints = get_taints(api_client, node_name)
    logger.debug("current taints: %s", taints)

    # Add "FailedAttestation" taint if it is not present
    if taints:
        if not any(taint.key == TAINT_KEY for taint in taints):
            taints.append(TAINT_SPEC)
    else:
        taints = [TAINT_SPEC]
    logger.debug("new taints: %s", taints)

    body = {"spec": {"taints": taints}}
    api_client.patch_node(node_name, body)


def remove_taint(api_client: CoreV1Api, node_name: str) -> None:
    logger.info("removing taint '%s' to node %s", TAINT_KEY, node_name)

    taints = get_taints(api_client, node_name)
    logger.debug("current taints: %s", taints)

    # Remove "FailedAttestation" taint if it is present
    if taints:
        taints = [taint for taint in taints if taint.key != TAINT_KEY]
    logger.debug("new taints: %s", taints)

    body = {"spec": {"taints": taints}}
    api_client.patch_node(node_name, body)


def get_taints(api_client: CoreV1Api, node_name: str) -> dict[str, str] | None:
    node = api_client.list_node(field_selector=f"metadata.name={node_name}").items[0]
    return node.spec.taints
