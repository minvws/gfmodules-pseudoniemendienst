-- Store the organization identifiers in admin as external ids that carry their type (`<type>:<identifier>`,
-- gfmodules-coordination-private#1218). Both identifiers only held OIN numbers so far: oin:<OIN>. The PRS Beheer API
-- also accepts the ura: and kvk: types.
--
-- Values that already carry a type are left alone. The HSM key labels and key versions are not affected: an OIN
-- organization keeps its oin-<OIN> labels.
UPDATE admin.organizations
SET external_id = 'oin:' || external_id
WHERE external_id IS NOT NULL
    AND position(':' IN external_id) = 0;

UPDATE admin.certificates
SET organization_identifier = 'oin:' || organization_identifier
WHERE organization_identifier IS NOT NULL
    AND position(':' IN organization_identifier) = 0;
