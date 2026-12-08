# CARLOS Patient Portal documentation

Start here. Read in this order:

1. [The README](../README.md): what the portal is, its status, and a five-minute demo.
2. [Local setup](setup.md): the virtual environment, the database and its migrations, running it.
3. [Configuration](configuration.md): the `PATIENT_PORTAL_` settings, with
   [every setting](configuration.md#every-setting) listed at the end.
4. [Testing](testing.md).
5. [Pilot operations](operations.md), the [deployment guide](../deploy/README.md) and the
   [real-data readiness record](../deploy/REAL_DATA_READINESS.md).
6. [Security and privacy](security-privacy.md).

Reference:

- [Architecture overview](architecture/overview.md): the processes, who calls the portal, what it
  sends, and what changed since the runtime decision.
- [Route map](architecture/route-map.md): every route, the module it belongs to and its handler.
- [The module gate](architecture/module-gate.md): the clinic modules, what "off" looks like, and
  how to classify a new route.
- [Payment requests](payment-requests.md): the lifecycle, from create and confirm to paid.
- [The CARLOS internal API](carlos-internal-api.md): the routes CARLOS and its jobs call.
- [Invites, activation, sign-up and the patient API](patient-api.md).
- [Sending to myCarlos](mycarlos-sending.md) and the
  [myCarlos delivery contract](architecture/mycarlos-delivery.md).
- [Interoperability](interoperability.md) and
  [producer interoperability](architecture/producer-interoperability.md).
- [Why the portal is a separate Python service](architecture/patient-portal-runtime.md).
- [Decisions](decisions.md): the decisions on record, one line each, with where they are written.
- [Open work](open-work.md): what is built but off, known limits, open questions, and the pull
  requests in flight.
- [Product spec](product-spec.md).
- [APNs key operations](apns-key-operations.md).
