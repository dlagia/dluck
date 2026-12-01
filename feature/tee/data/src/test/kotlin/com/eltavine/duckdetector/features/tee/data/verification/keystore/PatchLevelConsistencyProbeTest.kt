/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.tee.data.verification.keystore

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.AttestedApplicationInfo
import com.eltavine.duckdetector.capability.attestation.data.AttestedAuthState
import com.eltavine.duckdetector.capability.attestation.data.AttestedDeviceInfo
import com.eltavine.duckdetector.capability.attestation.data.AttestedKeyProperties
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PatchLevelConsistencyProbeTest {

    @Test
    fun `matching OS year-month and vendor exact date report clean`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-05")
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-01")
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { "2026-11-05" },
        )

        val result = probe.inspect(
            snapshot(
                osPatchLevel = "2026-11",
                vendorPatchLevel = "2026-11-01",
                bootPatchLevel = "2026-11-01",
            ),
        )

        assertEquals(PatchLevelConsistencyAnomalyKind.NONE, result.anomalyKind)
        assertEquals(2, result.comparisons.size)
        assertTrue(result.comparisons.all { it.matches })
        assertTrue(result.unavailableScopes.isEmpty())
        assertTrue(result.detail.contains("OS matched"))
        assertTrue(result.detail.contains("Vendor matched"))
        assertTrue(result.detail.contains("Boot attested=2026-11-01"))
    }

    @Test
    fun `vendor day-only mismatch with aligned OS detects spoof conflict`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-01")
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-05")
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { "2026-11-01" },
        )

        val result = probe.inspect(
            snapshot(
                osPatchLevel = "2026-11",
                vendorPatchLevel = "2026-11-01",
                bootPatchLevel = "2026-11-01",
            ),
        )

        assertEquals(PatchLevelConsistencyAnomalyKind.MISMATCH, result.anomalyKind)
        assertTrue(result.comparisons.single { it.scope == PatchLevelScope.OS }.matches)
        assertFalse(result.comparisons.single { it.scope == PatchLevelScope.VENDOR }.matches)
        assertTrue(result.detail.contains("Vendor mismatched"))
        assertTrue(result.detail.contains("2026-11-05"))
        assertTrue(result.detail.contains("2026-11-01"))
    }

    @Test
    fun `OS month mismatch with aligned vendor reports mismatch`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY -> Result.success("2026-12-01")
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-01")
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { "2026-12-01" },
        )

        val result = probe.inspect(
            snapshot(
                osPatchLevel = "2026-11",
                vendorPatchLevel = "2026-11-01",
            ),
        )

        assertEquals(PatchLevelConsistencyAnomalyKind.MISMATCH, result.anomalyKind)
        assertFalse(result.comparisons.single { it.scope == PatchLevelScope.OS }.matches)
        assertTrue(result.comparisons.single { it.scope == PatchLevelScope.VENDOR }.matches)
    }

    @Test
    fun `distinct OS and vendor partition patch dates do not cross-compare`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-05")
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY -> Result.success("2025-08-01")
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { "2026-11-05" },
        )

        val result = probe.inspect(
            snapshot(
                osPatchLevel = "2026-11",
                vendorPatchLevel = "2025-08-01",
            ),
        )

        assertEquals(PatchLevelConsistencyAnomalyKind.NONE, result.anomalyKind)
        assertTrue(result.comparisons.all { it.matches })
    }

    @Test
    fun `zero-day attested vendor patch compares year-month only`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-05")
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-05")
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { null },
        )

        val matched = probe.inspect(snapshot(osPatchLevel = "2026-11", vendorPatchLevel = "2026-11-00"))
        assertEquals(PatchLevelConsistencyAnomalyKind.NONE, matched.anomalyKind)

        val mismatched = probe.inspect(snapshot(osPatchLevel = "2026-11", vendorPatchLevel = "2026-10-00"))
        assertEquals(PatchLevelConsistencyAnomalyKind.MISMATCH, mismatched.anomalyKind)
        assertFalse(mismatched.comparisons.single { it.scope == PatchLevelScope.VENDOR }.matches)
    }

    @Test
    fun `falls back to Build VERSION SECURITY_PATCH when OS property read fails`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY ->
                        Result.failure(SecurityException("denied"))
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-01")
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { "2026-11-01" },
        )

        val result = probe.inspect(snapshot(osPatchLevel = "2026-11", vendorPatchLevel = "2026-11-01"))

        assertEquals(PatchLevelConsistencyAnomalyKind.NONE, result.anomalyKind)
        assertEquals(
            PatchLevelConsistencyProbe.BUILD_SECURITY_PATCH_SOURCE,
            result.comparisons.single { it.scope == PatchLevelScope.OS }.runtimeSource,
        )
    }

    @Test
    fun `unreadable or missing vendor property yields partially evaluated instead of clean`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY -> Result.success("2026-11-01")
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY ->
                        Result.failure(SecurityException("denied"))
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { null },
        )

        val result = probe.inspect(snapshot(osPatchLevel = "2026-11", vendorPatchLevel = "2026-11-01"))

        assertEquals(PatchLevelConsistencyAnomalyKind.PARTIALLY_EVALUATED, result.anomalyKind)
        assertEquals(1, result.comparisons.size)
        assertEquals(1, result.unavailableScopes.size)
        assertTrue(result.unavailableScopes.single().contains("read failed"))
    }

    @Test
    fun `malformed dates stay unavailable and never suppress another scope mismatch`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { key ->
                when (key) {
                    PatchLevelConsistencyProbe.OS_SECURITY_PATCH_PROPERTY -> Result.success("2026-12-01")
                    PatchLevelConsistencyProbe.VENDOR_SECURITY_PATCH_PROPERTY -> Result.success("2026-02-30")
                    else -> Result.success(null)
                }
            },
            readBuildSecurityPatch = { null },
        )

        val result = probe.inspect(snapshot(osPatchLevel = "2026-11", vendorPatchLevel = "0020-26-11"))

        assertEquals(PatchLevelConsistencyAnomalyKind.MISMATCH, result.anomalyKind)
        assertEquals(1, result.comparisons.size)
        assertEquals(PatchLevelScope.OS, result.comparisons.single().scope)
        assertEquals(1, result.unavailableScopes.size)
    }

    @Test
    fun `software or missing attestation reports unavailable`() {
        val probe = PatchLevelConsistencyProbe(
            readProperty = { Result.success("2026-11-01") },
            readBuildSecurityPatch = { "2026-11-01" },
        )

        val software = probe.inspect(
            snapshot(tier = TeeTier.SOFTWARE, osPatchLevel = "2026-10", vendorPatchLevel = "2026-10-01"),
        )
        assertEquals(PatchLevelConsistencyAnomalyKind.UNAVAILABLE, software.anomalyKind)

        val missingExt = probe.inspect(
            snapshot(trustedIndex = null, osPatchLevel = "2026-10", vendorPatchLevel = "2026-10-01"),
        )
        assertEquals(PatchLevelConsistencyAnomalyKind.UNAVAILABLE, missingExt.anomalyKind)
    }

    private fun snapshot(
        tier: TeeTier = TeeTier.TEE,
        trustedIndex: Int? = 0,
        osPatchLevel: String? = null,
        vendorPatchLevel: String? = null,
        bootPatchLevel: String? = null,
    ): AttestationSnapshot = AttestationSnapshot(
        tier = tier,
        attestationVersion = 4,
        keymasterVersion = 4,
        attestationTier = tier,
        keymasterTier = tier,
        challengeVerified = true,
        challengeSummary = "len=32",
        rootOfTrust = null,
        osVersion = "13.0.0",
        osPatchLevel = osPatchLevel,
        vendorPatchLevel = vendorPatchLevel,
        bootPatchLevel = bootPatchLevel,
        keyProperties = AttestedKeyProperties(),
        authState = AttestedAuthState(),
        applicationInfo = AttestedApplicationInfo(),
        deviceInfo = AttestedDeviceInfo(),
        deviceUniqueAttestation = false,
        trustedAttestationIndex = trustedIndex,
        rawCertificates = emptyList(),
        displayCertificates = emptyList(),
    )
}
