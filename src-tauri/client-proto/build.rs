fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../proto");

    tonic_prost_build::configure()
        // These types contain sensitive data.
        .skip_debug([
            "SaveServiceLocationsRequest",
            "PostureMonitorRequest",
            "PostureChallengeRequest",
            "PostureReportRequest",
            "DeviceKeyChallengeRequest",
            "DeviceKeyRegisterRequest",
        ])
        // Enable optional fields.
        .protoc_arg("--experimental_allow_proto3_optional")
        // Make sure empty DNS is deserialized correctly as `None`.
        .type_attribute(".DeviceConfig", "#[serde_as]")
        .field_attribute(
            ".DeviceConfig.dns",
            "#[serde_as(deserialize_as = \"NoneAsEmptyString\")]",
        )
        // Make all messages serde-serializable.
        .type_attribute(".", "#[derive(serde::Serialize,serde::Deserialize)]")
        // `ServiceLocation` is persisted as JSON by the daemon. Tolerate these fields being absent
        // in files written by older clients. Deliberately per-field rather than a container-level
        // `#[serde(default)]`, so a truncated or corrupt file still fails to deserialize instead of
        // quietly becoming "no locations".
        .field_attribute(
            ".xguard.client.v1.ServiceLocation.core_location_id",
            "#[serde(default)]",
        )
        .field_attribute(
            ".xguard.client.v1.ServiceLocation.posture_check_required",
            "#[serde(default)]",
        )
        // [2.2] These repeated fields are absent in responses from pre-2.2 edges.
        .field_attribute(
            ".xguard.client_types.DeviceConfig.steps",
            "#[serde(default)]",
        )
        .field_attribute(
            ".xguard.client_types.MfaConfigStartResponse.available_methods",
            "#[serde(default)]",
        )
        .field_attribute(
            ".xguard.client_types.MfaConfigFido2ChallengeResponse.credential_ids",
            "#[serde(default)]",
        )
        // [2.2] FIDO2 setup fields and the email fallback's recovery codes, absent on older edges.
        .field_attribute(
            ".xguard.client_types.MfaConfigAuthorizeResponse.recovery_codes",
            "#[serde(default)]",
        )
        .field_attribute(
            ".xguard.client_types.CodeMfaSetupStartResponse.fido2_creation_challenge",
            "#[serde(default)]",
        )
        .field_attribute(
            ".xguard.client_types.CodeMfaSetupFinishRequest.name",
            "#[serde(default)]",
        )
        .field_attribute(
            ".xguard.client_types.CodeMfaSetupFinishRequest.fido2_attestation",
            "#[serde(default)]",
        )
        // Use proto defaults for missing fields in enrollment types that
        // may differ across proxy versions.
        .type_attribute(".xguard.client_types.AdminInfo", "#[serde(default)]")
        .type_attribute(".xguard.client_types.InitialUserInfo", "#[serde(default)]")
        .type_attribute(
            ".xguard.client_types.EnrollmentSettings",
            "#[serde(default)]",
        )
        .type_attribute(".xguard.client_types.InstanceInfo", "#[serde(default)]")
        // [XGuard] Posture probe inputs, stored as JSON by the client, and the probe facts.
        .type_attribute(
            ".xguard.client_types.PostureProbeConfig",
            "#[serde(default)]",
        )
        .type_attribute(".xguard.client_types.PostureEdrAgent", "#[serde(default)]")
        .type_attribute(
            ".xguard.client_types.PostureProcessMatch",
            "#[serde(default)]",
        )
        .type_attribute(".xguard.client_types.MfaCapabilities", "#[serde(default)]")
        .type_attribute(
            ".xguard.client_types.EnrollmentStartResponse",
            "#[serde(default)]",
        )
        // Continuous posture responses: tolerate fields a newer or older Edge leaves out.
        .type_attribute(".xguard.client_types.PostureChallenge", "#[serde(default)]")
        .type_attribute(
            ".xguard.client_types.PostureReportResponse",
            "#[serde(default)]",
        )
        // Wave B hardware device identity: omit unset optional fields to keep legacy wire shapes.
        .type_attribute(
            ".xguard.client_types.HardwareKeySignature",
            "#[serde(default)]",
        )
        .type_attribute(
            ".xguard.client_types.HardwareKeyAttestation",
            "#[serde(default)]",
        )
        .type_attribute(
            ".xguard.client_types.DeviceKeyChallengeRequest",
            "#[serde(default)]",
        )
        .type_attribute(
            ".xguard.client_types.DeviceKeyChallengeResponse",
            "#[serde(default)]",
        )
        .type_attribute(
            ".xguard.client_types.DeviceKeyRegisterRequest",
            "#[serde(default)]",
        )
        .type_attribute(
            ".xguard.client_types.DeviceKeyRegisterResponse",
            "#[serde(default)]",
        )
        .field_attribute(
            ".xguard.client_types.PostureConnectRequest.hardware_signature",
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".xguard.client_types.PostureReportRequest.hardware_key_signature",
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".xguard.client_types.PostureReportRequest.hardware_key_fingerprint",
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".xguard.client_types.MfaFlowStartRequest.hardware_signature",
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".xguard.client_types.ClientMfaStartRequest.hardware_signature",
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".xguard.client_types.DeviceKeyRegisterRequest.attestation",
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        )
        .field_attribute(
            ".xguard.client_types.HardwareKeyAttestation.attestation_object_b64",
            "#[serde(default, skip_serializing_if = \"Option::is_none\")]",
        )
        .compile_protos(
            &[
                "../proto/v1/client/client.proto",
                "../proto/v1/core/proxy.proto",
                "../proto/common/client_types.proto",
            ],
            &["../proto"],
        )?;

    Ok(())
}
