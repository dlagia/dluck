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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.tee.data.verification.keystore.PatchLevelComparison
import com.eltavine.duckdetector.features.tee.data.verification.keystore.PatchLevelConsistencyAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.keystore.PatchLevelConsistencyResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.PatchLevelScope
import com.eltavine.duckdetector.features.tee.domain.TeePatchGrade
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.toDetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportReducerPatchLevelTest {

    private val reducer = TeeReportReducer()

    @Test
    fun `aligned patch levels report pass with zero tamper score`() {
        val aligned = PatchLevelConsistencyResult(
            probeRan = true,
            anomalyKind = PatchLevelConsistencyAnomalyKind.NONE,
            runtimeOsPatchLevel = "2026-11-01",
            runtimeVendorPatchLevel = "2026-11-01",
            attestedOsPatchLevel = "2026-11",
            attestedVendorPatchLevel = "2026-11-01",
            attestedBootPatchLevel = "2026-11-01",
            comparisons = listOf(
                PatchLevelComparison(
                    scope = PatchLevelScope.OS,
                    runtimeSource = "ro.build.version.security_patch",
                    runtimeValue = "2026-11-01",
                    attestedTag = "OS_PATCHLEVEL",
                    attestedValue = "2026-11",
                    matches = true,
                ),
                PatchLevelComparison(
                    scope = PatchLevelScope.VENDOR,
                    runtimeSource = "ro.vendor.build.security_patch",
                    runtimeValue = "2026-11-01",
                    attestedTag = "VENDOR_PATCHLEVEL",
                    attestedValue = "2026-11-01",
                    matches = true,
                ),
            ),
            detail = "OS matched (ro.build.version.security_patch=2026-11-01 vs OS_PATCHLEVEL=2026-11). " +
                "Vendor matched (ro.vendor.build.security_patch=2026-11-01 vs VENDOR_PATCHLEVEL=2026-11-01).",
        )

        val report = reducer.reduce(baseArtifacts(patchConsistency = aligned))

        assertEquals(TeeVerdict.CONSISTENT, report.verdict)
        assertEquals(DetectorStatus.allClear(), report.toDetectorStatus())
        assertEquals(0, report.tamperScore)
        assertEquals(0, report.supplementaryIndicatorCount)
        assertEquals(TeePatchGrade.MATCHED, report.patchState.grade)
        val row = report.sections.single { it.title == "Attestation" }.items
            .single { it.title == "Patch levels" }
        assertEquals(TeeSignalLevel.PASS, row.level)
    }

    @Test
    fun `vendor patch mismatch raises supplementary warning and warning status`() {
        val baseline = reducer.reduce(baseArtifacts())
        val mismatch = PatchLevelConsistencyResult(
            probeRan = true,
            anomalyKind = PatchLevelConsistencyAnomalyKind.MISMATCH,
            runtimeOsPatchLevel = "2026-11-01",
            runtimeVendorPatchLevel = "2026-11-05",
            attestedOsPatchLevel = "2026-11",
            attestedVendorPatchLevel = "2026-11-01",
            attestedBootPatchLevel = "2026-11-01",
            comparisons = listOf(
                PatchLevelComparison(
                    scope = PatchLevelScope.OS,
                    runtimeSource = "ro.build.version.security_patch",
                    runtimeValue = "2026-11-01",
                    attestedTag = "OS_PATCHLEVEL",
                    attestedValue = "2026-11",
                    matches = true,
                ),
                PatchLevelComparison(
                    scope = PatchLevelScope.VENDOR,
                    runtimeSource = "ro.vendor.build.security_patch",
                    runtimeValue = "2026-11-05",
                    attestedTag = "VENDOR_PATCHLEVEL",
                    attestedValue = "2026-11-01",
                    matches = false,
                ),
            ),
            detail = "Vendor mismatched (ro.vendor.build.security_patch=2026-11-05 vs VENDOR_PATCHLEVEL=2026-11-01).",
        )

        val report = reducer.reduce(baseArtifacts(patchConsistency = mismatch))

        assertEquals(TeeVerdict.CONSISTENT, report.verdict)
        assertEquals(DetectorStatus.warning(), report.toDetectorStatus())
        assertEquals(baseline.supplementaryIndicatorCount + 1, report.supplementaryIndicatorCount)
        assertEquals(baseline.tamperScore + 4, report.tamperScore)
        assertEquals(TeePatchGrade.WARNING, report.patchState.grade)
        assertEquals("2026-11-05", report.patchState.runtimeVendorPatchLevel)
        assertTrue(report.summary.contains("2026-11-05"))
        val row = report.sections.single { it.title == "Attestation" }.items
            .single { it.title == "Patch levels" }
        assertEquals(TeeSignalLevel.WARN, row.level)
    }

    @Test
    fun `wide OS patch drift grades as suspicious while keeping supplementary warn`() {
        val mismatch = PatchLevelConsistencyResult(
            probeRan = true,
            anomalyKind = PatchLevelConsistencyAnomalyKind.MISMATCH,
            runtimeOsPatchLevel = "2026-11-01",
            attestedOsPatchLevel = "2026-06",
            comparisons = listOf(
                PatchLevelComparison(
                    scope = PatchLevelScope.OS,
                    runtimeSource = "ro.build.version.security_patch",
                    runtimeValue = "2026-11-01",
                    attestedTag = "OS_PATCHLEVEL",
                    attestedValue = "2026-06",
                    matches = false,
                ),
            ),
            detail = "OS mismatched (ro.build.version.security_patch=2026-11-01 vs OS_PATCHLEVEL=2026-06).",
        )

        val report = reducer.reduce(baseArtifacts(patchConsistency = mismatch))

        assertEquals(TeePatchGrade.SUSPICIOUS, report.patchState.grade)
        assertEquals(DetectorStatus.warning(), report.toDetectorStatus())
    }

    @Test
    fun `partial and unavailable patch comparisons stay informational with zero score`() {
        val baseline = reducer.reduce(baseArtifacts())
        for (kind in listOf(
            PatchLevelConsistencyAnomalyKind.PARTIALLY_EVALUATED,
            PatchLevelConsistencyAnomalyKind.UNAVAILABLE,
        )) {
            val result = PatchLevelConsistencyResult(
                probeRan = true,
                anomalyKind = kind,
                detail = "Partial or unavailable.",
            )
            val report = reducer.reduce(baseArtifacts(patchConsistency = result))
            assertEquals(baseline.tamperScore, report.tamperScore)
            assertEquals(baseline.supplementaryIndicatorCount, report.supplementaryIndicatorCount)
            assertEquals(TeePatchGrade.UNKNOWN, report.patchState.grade)
            val row = report.sections.single { it.title == "Attestation" }.items
                .single { it.title == "Patch levels" }
            assertEquals(TeeSignalLevel.INFO, row.level)
        }
    }

    @Test
    fun `monthDistance uses calendar year-month rather than day-sensitive period`() {
        assertEquals(0, monthDistance("2026-11-05", "2026-11"))
        assertEquals(1, monthDistance("2026-11-05", "2026-12"))
        assertEquals(5, monthDistance("2026-11-01", "2026-06"))
        assertEquals(null, monthDistance("2026-11-99", "2026-11"))
        assertEquals(null, monthDistance("invalid", "2026-11"))
    }
}
