"""Fake branding for mail tests; contains no patient message or live credential."""

from carlos_patient_portal.clinic_footer import (
    ClinicFooterLogo,
    ClinicFooterSnapshot,
    footer_revision,
)


def fake_footer(clinic_id="default", text="FAKE Mandatory Clinic", logo=True):
    image = (
        ClinicFooterLogo("clinic-logo-fake@carlos-emr", "image/png", b"FAKE-logo") if logo else None
    )
    html = "<b>" + text + "</b>"
    return ClinicFooterSnapshot(clinic_id, html, text, footer_revision(html, text, image), image)


class FakeFooterProvider:
    def __init__(self, snapshot):
        self.current = snapshot
        self.calls = 0

    def snapshot(self):
        self.calls += 1
        return self.current


def trust_fake_footer(monkeypatch, audit_directory):
    """Every sender the portal builds gets the fake footer and a private audit directory.

    For tests of a sender built with its defaults (`build_portal_email_sender`, the app): the
    footer step then runs as in a configured portal, with this fake branding.
    """
    from carlos_patient_portal import email_delivery
    from carlos_patient_portal.footer_audit import FooterAuditStore

    audit_directory.mkdir(mode=0o700, exist_ok=True)
    audit_directory.chmod(0o700)
    monkeypatch.setattr(
        email_delivery,
        "HttpsClinicFooterProvider",
        lambda settings: FakeFooterProvider(fake_footer(settings.clinic_id)),
    )
    monkeypatch.setattr(
        email_delivery,
        "FooterAuditStore",
        lambda directory, clinic_id: FooterAuditStore(str(audit_directory), clinic_id),
    )
