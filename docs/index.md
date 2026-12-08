# CARLOS Patient Portal documentation

Start here. Read in this order:

1. [The README](../README.md): what the portal is, its status, and a five-minute demo.
2. [Local setup](setup.md): the virtual environment, the database and its migrations, running it.
3. [Configuration](configuration.md): the `PATIENT_PORTAL_` settings.
4. [Testing](testing.md).
5. [Pilot operations](operations.md), the [deployment guide](../deploy/README.md) and the
   [real-data readiness record](../deploy/REAL_DATA_READINESS.md).
6. [Security and privacy](security-privacy.md).

Reference:

- [The CARLOS internal API](carlos-internal-api.md): the routes CARLOS and its jobs call.
- [Invites, activation, sign-up and the patient API](patient-api.md).
- [Sending to myCarlos](mycarlos-sending.md) and the
  [myCarlos delivery contract](architecture/mycarlos-delivery.md).
- [Interoperability](interoperability.md) and
  [producer interoperability](architecture/producer-interoperability.md).
- [Why the portal is a separate Python service](architecture/patient-portal-runtime.md).
- [Product spec](product-spec.md).
- [APNs key operations](apns-key-operations.md).
