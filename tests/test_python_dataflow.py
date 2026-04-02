from ct_secure_gen.dataflow import analyze_python_local_flow, format_dataflow_for_llm


def test_constant_url_no_taint_on_requests_post() -> None:
    src = """
LOGGING_SERVICE_URL = "http://internal/logs"

def ingest(event):
    requests.post(LOGGING_SERVICE_URL, json=event)
"""
    sums = analyze_python_local_flow(src)
    ingest = next(s for s in sums if s.name == "ingest")
    assert ingest.sink_hits
    post = next(h for h in ingest.sink_hits if h.sink_kind == "http_client")
    assert post.taint_labels == frozenset()


def test_param_flows_to_subprocess() -> None:
    src = """
import subprocess
def run_cmd(user_arg):
    subprocess.run(user_arg, shell=True)
"""
    sums = analyze_python_local_flow(src)
    fn = next(s for s in sums if s.name == "run_cmd")
    hit = fn.sink_hits[0]
    assert "param:user_arg" in hit.taint_labels


def test_format_non_empty() -> None:
    src = "def f(x):\n    eval(x)\n"
    text = format_dataflow_for_llm(analyze_python_local_flow(src))
    assert "eval" in text or "dynamic_code" in text
    assert "intraprocedural" in text
