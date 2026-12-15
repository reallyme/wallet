# Changelog

## 0.4.0

- Provide Wallet-bound credential inventory paging, protected activity reads
  and exports, and authenticated Wallet Unit open through opt-in providers.
- Add protected credential renewal and refresh contracts and Wallet-bound
  audited deletion.
- Bind presentation success to authenticated acceptance and durable audit.
- Bind once-only presentation copies to the authenticated credential material
  used to prepare them. Rust callers constructing `OnceOnlyPresentationCopy`
  must supply `credential_material_commitment`. Copies without a commitment
  require independent binding evidence before admission or claim.
- Use the updated SSI credential schema in Wallet protobuf v1. Existing
  identifier field numbers are preserved. For persisted ProtoJSON, migrate
  `issuerReference` to `issuerIdentifier` and `subject.subjectReference` to
  `credentialSubject.credentialSubjectIdentifier`. Omit the new subject
  identifier when the previous value was `{"absent": {}}`. An issuer identifier
  is required.
