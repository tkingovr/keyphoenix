-- Vaults, and what is kept in them. Only names and dates are stored.
ALTER TABLE applications DROP CONSTRAINT applications_kind_check,
    ADD CONSTRAINT applications_kind_check CHECK (kind IN ('app_registration', 'service_principal', 'vault'));
ALTER TABLE credentials DROP CONSTRAINT credentials_kind_check,
    ADD CONSTRAINT credentials_kind_check CHECK (kind IN ('client_secret', 'certificate', 'saml_signing_certificate', 'stored_secret', 'key'));
