"""Flow graph projection: DML inside a loop, and DML that only runs after the loop."""

from __future__ import annotations

from sfsec.analyzers.flow_graph import elements_in_loops, missing_faults, summarize_flow


def _flow() -> dict[str, object]:
    return {
        "fullName": "Account_Loop",
        "label": "Account Loop",
        "status": "Active",
        "processType": "AutoLaunchedFlow",
        "apiVersion": 50,
        "start": {"triggerType": "RecordAfterSave", "object": "Account", "connector": {"targetReference": "Each"}},
        "loops": {
            "name": "Each",
            "nextValueConnector": {"targetReference": "Create_It"},
            "noMoreValuesConnector": {"targetReference": "After"},
        },
        "recordCreates": {
            "name": "Create_It",
            "connector": {"targetReference": "Each"},
        },
        "recordUpdates": {"name": "After"},
    }


def test_dml_on_the_iteration_path_is_inside_the_loop() -> None:
    hits = elements_in_loops(_flow())
    assert hits == [{"loop": "Each", "element": "Create_It", "kind": "recordCreates"}]


def test_dml_after_the_loop_is_not_inside_it() -> None:
    names = {hit["element"] for hit in elements_in_loops(_flow())}
    assert "After" not in names


def test_fault_connector_and_before_save() -> None:
    flow = _flow()
    assert missing_faults(flow)
    flow["recordCreates"] = {
        "name": "Create_It",
        "connector": {"targetReference": "Each"},
        "faultConnector": {"targetReference": "Faulted"},
    }
    flow["recordUpdates"] = {"name": "After", "faultConnector": {"targetReference": "Faulted"}}
    assert not missing_faults(flow)
    flow["start"] = {"triggerType": "RecordBeforeSave", "object": "Account"}
    flow["recordUpdates"] = {"name": "After"}
    assert not missing_faults(flow)


def test_summary_drops_the_raw_graph() -> None:
    summary = summarize_flow(_flow())
    assert summary["loops_with_dml"]
    assert "loops" not in summary
    assert summary["object"] == "Account"
