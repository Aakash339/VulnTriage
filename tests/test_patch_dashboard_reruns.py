"""Exercise Streamlit's real rerun lifecycle with static snapshot fixtures."""

from streamlit.testing.v1 import AppTest
import pytest

from test_patch_validation import fixture_snapshot


def dashboard(npm=False):
    name, raw = (("package.json", b'{\n  "dependencies": {\n    "demo": "1.0.0"\n  }\n}\n')
                 if npm else ("requirements.txt", b"demo==1.0\n"))
    archive, data, _, _, _ = fixture_snapshot(name, raw)
    app = AppTest.from_string('''
import streamlit as st
from services.patch_dashboard import render_patches
render_patches(st.session_state["data"], st.session_state["archive"], st.session_state,
               reports=st.session_state.get("reports", False))
''')
    app.session_state["data"] = data
    app.session_state["archive"] = archive
    app.session_state["vulntriage_upload"] = archive.scan_identity
    return app.run()


def button(app, label):
    return next(b for b in app.button if b.label == label)


def generate(app, version="1.1"):
    app.selectbox[0].select("0").run()
    app.selectbox[1].select(version).run()
    button(app, "Generate Remediation Patch").click().run()
    assert not app.exception
    assert app.metric[0].value == "1"
    assert not any("No patches generated" in x.value for x in app.info)


def test_approval_refresh_and_navigation():
    app = dashboard()
    generate(app)
    button(app, "Validate Patch").click().run()
    assert app.metric[1].value == "1"
    app.text_input[0].set_value("Developer").run()
    button(app, "Approve patch").click().run()
    assert not app.exception and app.metric[2].value == "1"
    assert not any(b.label in ("Approve patch", "Reject patch") for b in app.button)
    assert any("Patch review: APPROVED" in x.value for x in app.markdown)
    app.session_state["reports"] = True
    app.run()
    assert not app.exception
    app.session_state["reports"] = False
    app.run()
    assert app.metric[2].value == "1"
    app.selectbox[0].select("0").run()
    app.selectbox[1].select("1.1").run()
    button(app, "Generate Remediation Patch").click().run()
    assert app.metric[0].value == "1" and app.metric[2].value == "1"


def test_rejection_refresh():
    app = dashboard()
    generate(app)
    app.text_input[0].set_value("Developer").run()
    app.text_area[0].set_value("Needs review").run()
    button(app, "Reject patch").click().run()
    assert not app.exception and app.metric[3].value == "1"
    assert not any(b.label in ("Approve patch", "Reject patch") for b in app.button)
    assert any("Patch review: REJECTED" in x.value for x in app.markdown)


def test_npm_review_refresh():
    app = dashboard(npm=True)
    generate(app, "1.1.0")
    button(app, "Validate Patch").click().run()
    app.text_input[0].set_value("Developer").run()
    button(app, "Approve patch").click().run()
    assert not app.exception and app.metric[2].value == "1"
    assert not any(b.label == "Approve patch" for b in app.button)
