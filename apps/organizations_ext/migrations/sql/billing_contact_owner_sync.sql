-- Copies each new designation between organizationuser.is_billing_contact and
-- organizations_ext_organizationowner, which only the previous release uses, so
-- both releases can run against this schema: during a rolling upgrade, and
-- after a downgrade. Clearing the flag leaves the owner row, because the
-- previous release fails on an organization without one.
-- Drop both triggers together with the table.
--
-- The triggers fire each other. That ends after one round because each writes
-- only rows that differ.

-- The previous release created an organization or transferred its ownership.
CREATE FUNCTION organizations_ext_owner_to_billing_contact() RETURNS trigger AS $$
BEGIN
    UPDATE organizations_ext_organizationuser
    SET is_billing_contact = false
    WHERE organization_id = NEW.organization_id
      AND is_billing_contact
      AND id <> NEW.organization_user_id;

    UPDATE organizations_ext_organizationuser
    SET is_billing_contact = true
    WHERE id = NEW.organization_user_id
      AND organization_id = NEW.organization_id
      AND NOT is_billing_contact;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER owner_to_billing_contact
    AFTER INSERT OR UPDATE ON organizations_ext_organizationowner
    FOR EACH ROW
    EXECUTE FUNCTION organizations_ext_owner_to_billing_contact();

-- An organization without an owner row, or whose row names another
-- organization's member, gets no contact.
UPDATE organizations_ext_organizationuser ou
SET is_billing_contact = true
FROM organizations_ext_organizationowner o
WHERE o.organization_user_id = ou.id
  AND o.organization_id = ou.organization_id;

-- This release added a contact or changed who it is.
CREATE FUNCTION organizations_ext_billing_contact_to_owner() RETURNS trigger AS $$
BEGIN
    -- Another organization's row may name this member, which is unique.
    DELETE FROM organizations_ext_organizationowner
    WHERE organization_user_id = NEW.id
      AND organization_id <> NEW.organization_id;

    INSERT INTO organizations_ext_organizationowner AS o
        (organization_id, organization_user_id)
    VALUES (NEW.organization_id, NEW.id)
    ON CONFLICT (organization_id) DO UPDATE
        SET organization_user_id = EXCLUDED.organization_user_id
        WHERE o.organization_user_id <> EXCLUDED.organization_user_id;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER billing_contact_to_owner
    AFTER INSERT OR UPDATE OF is_billing_contact
    ON organizations_ext_organizationuser
    FOR EACH ROW
    WHEN (NEW.is_billing_contact)
    EXECUTE FUNCTION organizations_ext_billing_contact_to_owner();
