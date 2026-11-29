import io
import xml.sax
import xml.sax.handler

import defusedxml.ElementTree as DET
from flask import Blueprint, request
from lxml import etree

bp = Blueprint("xml_import", __name__)


@bp.route("/import", methods=["POST"])
def import_xml():
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    root = etree.fromstring(request.data, parser)  # GT:PY-XXE-01|vuln|CWE-611|taint|
    return root.tag


@bp.route("/import/sax", methods=["POST"])
def import_sax():
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, True)
    parser.setContentHandler(xml.sax.ContentHandler())
    parser.parse(io.BytesIO(request.data))  # GT:PY-XXE-02|vuln|CWE-611|taint|
    return "ok"


@bp.route("/import/v2", methods=["POST"])
def import_v2():
    root = DET.fromstring(request.data)  # GT:PY-XXE-S1|safe|CWE-611|defusedxml|
    return root.tag


@bp.route("/import/v3", methods=["POST"])
def import_v3():
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    root = etree.fromstring(request.data, parser)  # GT:PY-XXE-S2|safe|CWE-611|hardened-parser|
    return root.tag
