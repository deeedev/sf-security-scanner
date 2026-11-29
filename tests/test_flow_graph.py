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


def test_nested_loops_report_the_inner_dml() -> None:
    flow = {
        "loops": [
            {
                "name": "Outer",
                "nextValueConnector": {"targetReference": "Inner"},
                "noMoreValuesConnector": {"targetReference": "After"},
            },
            {
                "name": "Inner",
                "nextValueConnector": {"targetReference": "Create"},
                "noMoreValuesConnector": {"targetReference": "Outer"},
            },
        ],
        "recordCreates": {"name": "Create", "connector": {"targetReference": "Inner"}},
        "recordUpdates": {"name": "After"},
    }
    hits = elements_in_loops(flow)
    assert {"loop": "Inner", "element": "Create", "kind": "recordCreates"} in hits
    assert {"loop": "Outer", "element": "Create", "kind": "recordCreates"} in hits
    assert all(hit["element"] != "After" for hit in hits)


def test_a_subflow_inside_a_loop_is_not_dml() -> None:
    flow = {
        "loops": {
            "name": "Each",
            "nextValueConnector": {"targetReference": "Call"},
            "noMoreValuesConnector": {"targetReference": "After"},
        },
        "subflows": {"name": "Call", "connector": {"targetReference": "Each"}},
        "recordUpdates": {"name": "After"},
    }
    assert elements_in_loops(flow) == []


def test_loop_fault_connector_is_not_the_iteration_path() -> None:
    flow = _flow()
    flow["loops"] = {
        "name": "Each",
        "nextValueConnector": {"targetReference": "Create_It"},
        "faultConnector": {"targetReference": "Faulted"},
        "noMoreValuesConnector": {"targetReference": "After"},
    }
    flow["recordCreates"] = [
        {"name": "Create_It", "connector": {"targetReference": "Each"}, "faultConnector": {"targetReference": "Noted"}},
        {"name": "Faulted"},
    ]
    flow["recordUpdates"] = {"name": "After", "faultConnector": {"targetReference": "Noted"}}
    hits = elements_in_loops(flow)
    assert [hit["element"] for hit in hits] == ["Create_It"]
    assert missing_faults(flow) == [{"element": "Faulted", "kind": "recordCreates"}]


def test_no_loops_and_malformed_connectors_do_not_crash() -> None:
    empty = {"fullName": "Quiet", "start": [{"triggerType": "RecordAfterSave", "object": "Account"}]}
    assert elements_in_loops(empty) == []
    assert missing_faults(empty) == []
    assert summarize_flow(empty)["loops_with_dml"] == []
    assert summarize_flow(empty)["object"] == "Account"
    malformed = {
        "loops": [
            {"name": "Each"},
            {"name": ""},
            "not-a-node",
            {"name": "Self", "nextValueConnector": {"targetReference": "Self"}},
            {"name": "Walk", "nextValueConnector": [{"targetReference": "Choose"}]},
        ],
        "decisions": {
            "name": "Choose",
            "rules": [{"connector": [{"targetReference": "Create"}]}, {"connector": {}}],
            "defaultConnector": {},
        },
        "recordCreates": [
            {"name": "Create", "connector": [{"targetReference": "Walk"}]},
            {"faultConnector": {"targetReference": None}},
        ],
        "assignments": {"name": "Note", "connector": "Create"},
        "start": [],
    }
    hits = elements_in_loops(malformed)
    assert hits == [{"loop": "Walk", "element": "Create", "kind": "recordCreates"}]
    assert missing_faults(malformed)
    assert summarize_flow(malformed)["triggerType"] is None


def test_summary_drops_the_raw_graph() -> None:
    summary = summarize_flow(_flow())
    assert summary["loops_with_dml"]
    assert "loops" not in summary
    assert summary["object"] == "Account"
