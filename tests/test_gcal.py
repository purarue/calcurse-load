from pathlib import Path

from calcurse_load.ext.gcal import create_calcurse_note
from gcal_index.__main__ import GcalAppointmentData, _parse_html_description


def test_description_links_in_note(tmp_path: Path) -> None:
    description = _parse_html_description(
        '<p><a href="https://example.org/room" target="_blank">Join call</a>'
        '<a href="https://example.org/doc">Agenda</a></p>'
    )
    assert description["links"] == [
        "https://example.org/room",
        "https://example.org/doc",
    ]
    event: GcalAppointmentData = {
        "summary": "Team call",
        "start": None,
        "end": None,
        "event_id": "meeting",
        "description": description,
        "location": "",
        "recurrence": [],
        "attendees": [],
        "event_link": "https://example.org/calendar/event",
    }

    name, _ = create_calcurse_note(event, tmp_path)
    lines = (tmp_path / name).read_text().splitlines()
    assert "https://example.org/calendar/event" in lines
    assert "Join call" in lines
    assert "https://example.org/room" in lines
    assert "https://example.org/doc" in lines
    assert "_blank" not in lines

    # Older indexes also stored the anchor's target attribute.
    description["links"].append("_blank")
    assert create_calcurse_note(event, tmp_path) == (name, False)
