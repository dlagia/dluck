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

import android.os.Build
import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.core.platform.HiddenSystemProperties
import java.time.LocalDate
import java.time.YearMonth

/**
 * Compares hardware-attested KeyMint/Keymaster security patch levels against runtime properties:
 * - Tag::OS_PATCHLEVEL (706, YYYYMM) against ro.build.version.security_patch (or Build.VERSION.SECURITY_PATCH)
 * - Tag::VENDOR_PATCHLEVEL (718, YYYYMMDD) against ro.vendor.build.security_patch
 *
 * Per AOSP Tag.aidl and keymaster_configuration.cpp, KeyMint populates OS_PATCHLEVEL as YYYYMM
 * from ro.build.version.security_patch and VENDOR_PATCHLEVEL as YYYYMMDD from
 * ro.vendor.build.security_patch. OS and vendor partitions may legitimately carry different dates
 * (e.g. Project Treble / GSI), so each scope is compared strictly against its own attested tag.
 * BOOT_PATCHLEVEL (719) is bootloader-supplied and has no standard app-readable runtime property,
 * so it is recorded for context only.
 */
class PatchLevelConsistencyProbe(
    private val readProperty: (String) -> Result<String?> = { key -> HiddenSystemProperties.read(key) },
    private val readBuildSecurityPatch: () -> String? = { Build.VERSION.SECURITY_PATCH },
) {

    fun inspect(snapshot: AttestationSnapshot): PatchLevelConsistencyResult {
        val attestedOs = snapshot.osPatchLevel?.trim()?.takeIf { it.isNotEmpty() }
        val attestedVendor = snapshot.vendorPatchLevel?.trim()?.takeIf { it.isNotEmpty() }
        val attestedBoot = snapshot.bootPatchLevel?.trim()?.takeIf { it.isNotEmpty() }

        if (snapshot.trustedAttestationIndex == null ||
            snapshot.tier !in setOf(TeeTier.TEE, TeeTier.STRONGBOX)
        ) {
            return PatchLevelConsistencyResult(
                probeRan = true,
                anomalyKind = PatchLevelConsistencyAnomalyKind.UNAVAILABLE,
                attestedOsPatchLevel = attestedOs,
                attestedVendorPatchLevel = attestedVendor,
                attestedBootPatchLevel = attestedBoot,
                detail = "Patch level comparison unavailable without hardware-backed attestation.",
            )
        }

        val osPropResult = readProperty(OS_SECURITY_PATCH_PROPERTY)
        val osPropRaw = osPropResult.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val osPropParsed = parseRuntimeDate(osPropRaw)
        val osBuildRaw = runCatching { readBuildSecurityPatch() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val osBuildParsed = parseRuntimeDate(osBuildRaw)

        val runtimeOsSource: String?
        val runtimeOsRaw: String?
        val runtimeOsDate: LocalDate?
        when {
            osPropParsed != null -> {
                runtimeOsSource = OS_SECURITY_PATCH_PROPERTY
                runtimeOsRaw = osPropRaw
                runtimeOsDate = osPropParsed
            }

            osBuildParsed != null -> {
                runtimeOsSource = BUILD_SECURITY_PATCH_SOURCE
                runtimeOsRaw = osBuildRaw
                runtimeOsDate = osBuildParsed
            }

            else -> {
                runtimeOsSource = null
                runtimeOsRaw = osPropRaw ?: osBuildRaw
                runtimeOsDate = null
            }
        }

        val vendorPropResult = readProperty(VENDOR_SECURITY_PATCH_PROPERTY)
        val vendorPropRaw = vendorPropResult.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val runtimeVendorDate = parseRuntimeDate(vendorPropRaw)

        val attestedOsMonth = parseAttestedYearMonth(attestedOs)
        val attestedVendorParsed = parseAttestedVendorPatch(attestedVendor)

        val comparisons = mutableListOf<PatchLevelComparison>()
        val unavailableScopes = mutableListOf<String>()

        if (runtimeOsDate != null && runtimeOsSource != null && runtimeOsRaw != null &&
            attestedOsMonth != null && attestedOs != null
        ) {
            val runtimeMonth = YearMonth.of(runtimeOsDate.year, runtimeOsDate.monthValue)
            comparisons += PatchLevelComparison(
                scope = PatchLevelScope.OS,
                runtimeSource = runtimeOsSource,
                runtimeValue = runtimeOsRaw,
                attestedTag = "OS_PATCHLEVEL",
                attestedValue = attestedOs,
                matches = runtimeMonth == attestedOsMonth,
            )
        } else {
            unavailableScopes += unavailableReason(
                scopeLabel = "OS patch",
                runtimeAvailable = runtimeOsDate != null,
                runtimeFailed = osPropResult.isFailure && osBuildParsed == null,
                attestedAvailable = attestedOsMonth != null,
            )
        }

        if (runtimeVendorDate != null && vendorPropRaw != null &&
            attestedVendorParsed != null && attestedVendor != null
        ) {
            val matches = when (attestedVendorParsed) {
                is ParsedVendorPatch.ExactDate -> runtimeVendorDate == attestedVendorParsed.date
                is ParsedVendorPatch.YearMonthOnly ->
                    YearMonth.of(runtimeVendorDate.year, runtimeVendorDate.monthValue) ==
                        attestedVendorParsed.yearMonth
            }
            comparisons += PatchLevelComparison(
                scope = PatchLevelScope.VENDOR,
                runtimeSource = VENDOR_SECURITY_PATCH_PROPERTY,
                runtimeValue = vendorPropRaw,
                attestedTag = "VENDOR_PATCHLEVEL",
                attestedValue = attestedVendor,
                matches = matches,
            )
        } else {
            unavailableScopes += unavailableReason(
                scopeLabel = "vendor patch",
                runtimeAvailable = runtimeVendorDate != null,
                runtimeFailed = vendorPropResult.isFailure,
                attestedAvailable = attestedVendorParsed != null,
            )
        }

        val anomalyKind = when {
            comparisons.any { !it.matches } -> PatchLevelConsistencyAnomalyKind.MISMATCH
            comparisons.isEmpty() -> PatchLevelConsistencyAnomalyKind.UNAVAILABLE
            unavailableScopes.isNotEmpty() -> PatchLevelConsistencyAnomalyKind.PARTIALLY_EVALUATED
            else -> PatchLevelConsistencyAnomalyKind.NONE
        }

        return PatchLevelConsistencyResult(
            probeRan = true,
            anomalyKind = anomalyKind,
            runtimeOsPatchLevel = runtimeOsRaw,
            runtimeVendorPatchLevel = vendorPropRaw,
            attestedOsPatchLevel = attestedOs,
            attestedVendorPatchLevel = attestedVendor,
            attestedBootPatchLevel = attestedBoot,
            comparisons = comparisons,
            unavailableScopes = unavailableScopes,
            detail = formatDetail(
                anomalyKind = anomalyKind,
                comparisons = comparisons,
                unavailableScopes = unavailableScopes,
                attestedBoot = attestedBoot,
            ),
        )
    }

    private fun unavailableReason(
        scopeLabel: String,
        runtimeAvailable: Boolean,
        runtimeFailed: Boolean,
        attestedAvailable: Boolean,
    ): String = when {
        !runtimeAvailable && !attestedAvailable -> "$scopeLabel (runtime and attested unavailable)"
        !runtimeAvailable && runtimeFailed -> "$scopeLabel (runtime property read failed)"
        !runtimeAvailable -> "$scopeLabel (runtime property unavailable)"
        else -> "$scopeLabel (attested tag unavailable)"
    }

    private fun formatDetail(
        anomalyKind: PatchLevelConsistencyAnomalyKind,
        comparisons: List<PatchLevelComparison>,
        unavailableScopes: List<String>,
        attestedBoot: String?,
    ): String = buildString {
        if (comparisons.isEmpty()) {
            append("No comparable runtime and attested security patch pair was available. ")
        }
        comparisons.forEach { comparison ->
            val label = when (comparison.scope) {
                PatchLevelScope.OS -> "OS"
                PatchLevelScope.VENDOR -> "Vendor"
            }
            val verdict = if (comparison.matches) "matched" else "mismatched"
            append("$label $verdict (${comparison.runtimeSource}=${comparison.runtimeValue} vs ")
            append("${comparison.attestedTag}=${comparison.attestedValue}). ")
        }
        if (unavailableScopes.isNotEmpty()) {
            append("Not evaluated: ${unavailableScopes.joinToString()}. ")
        }
        if (attestedBoot != null) {
            append("Boot attested=$attestedBoot (no runtime property). ")
        }
        if (anomalyKind == PatchLevelConsistencyAnomalyKind.MISMATCH) {
            append("Patch level disagreement does not by itself establish which source changed.")
        }
    }.trim()

    internal companion object {
        internal const val OS_SECURITY_PATCH_PROPERTY = "ro.build.version.security_patch"
        internal const val VENDOR_SECURITY_PATCH_PROPERTY = "ro.vendor.build.security_patch"
        internal const val BUILD_SECURITY_PATCH_SOURCE = "Build.VERSION.SECURITY_PATCH"

        private const val MIN_PATCH_YEAR = 2015
        private const val MAX_PATCH_YEAR = 2099
        private val FULL_DATE_REGEX = Regex("^(\\d{4})-(\\d{2})-(\\d{2})$")
        private val YEAR_MONTH_REGEX = Regex("^(\\d{4})-(\\d{2})$")

        internal fun parseRuntimeDate(raw: String?): LocalDate? {
            val match = raw?.trim()?.let(FULL_DATE_REGEX::matchEntire) ?: return null
            val year = match.groupValues[1].toIntOrNull() ?: return null
            val month = match.groupValues[2].toIntOrNull() ?: return null
            val day = match.groupValues[3].toIntOrNull() ?: return null
            if (year !in MIN_PATCH_YEAR..MAX_PATCH_YEAR) return null
            return runCatching { LocalDate.of(year, month, day) }.getOrNull()
        }

        internal fun parseAttestedYearMonth(raw: String?): YearMonth? {
            val trimmed = raw?.trim() ?: return null
            val ymMatch = YEAR_MONTH_REGEX.matchEntire(trimmed)
            if (ymMatch != null) {
                val year = ymMatch.groupValues[1].toIntOrNull() ?: return null
                val month = ymMatch.groupValues[2].toIntOrNull() ?: return null
                if (year !in MIN_PATCH_YEAR..MAX_PATCH_YEAR) return null
                return runCatching { YearMonth.of(year, month) }.getOrNull()
            }
            val fullMatch = FULL_DATE_REGEX.matchEntire(trimmed) ?: return null
            val year = fullMatch.groupValues[1].toIntOrNull() ?: return null
            val month = fullMatch.groupValues[2].toIntOrNull() ?: return null
            val day = fullMatch.groupValues[3].toIntOrNull() ?: return null
            if (year !in MIN_PATCH_YEAR..MAX_PATCH_YEAR) return null
            if (day != 0 && runCatching { LocalDate.of(year, month, day) }.isFailure) return null
            return runCatching { YearMonth.of(year, month) }.getOrNull()
        }

        internal fun parseAttestedVendorPatch(raw: String?): ParsedVendorPatch? {
            val trimmed = raw?.trim() ?: return null
            val match = FULL_DATE_REGEX.matchEntire(trimmed)
            if (match != null) {
                val year = match.groupValues[1].toIntOrNull() ?: return null
                val month = match.groupValues[2].toIntOrNull() ?: return null
                val day = match.groupValues[3].toIntOrNull() ?: return null
                if (year !in MIN_PATCH_YEAR..MAX_PATCH_YEAR) return null
                return if (day == 0) {
                    runCatching { YearMonth.of(year, month) }.getOrNull()
                        ?.let(ParsedVendorPatch::YearMonthOnly)
                } else {
                    runCatching { LocalDate.of(year, month, day) }.getOrNull()
                        ?.let(ParsedVendorPatch::ExactDate)
                }
            }
            val ymMatch = YEAR_MONTH_REGEX.matchEntire(trimmed) ?: return null
            val year = ymMatch.groupValues[1].toIntOrNull() ?: return null
            val month = ymMatch.groupValues[2].toIntOrNull() ?: return null
            if (year !in MIN_PATCH_YEAR..MAX_PATCH_YEAR) return null
            return runCatching { YearMonth.of(year, month) }.getOrNull()
                ?.let(ParsedVendorPatch::YearMonthOnly)
        }
    }
}

internal sealed interface ParsedVendorPatch {
    data class ExactDate(val date: LocalDate) : ParsedVendorPatch
    data class YearMonthOnly(val yearMonth: YearMonth) : ParsedVendorPatch
}

enum class PatchLevelConsistencyAnomalyKind {
    NOT_RUN,
    NONE,
    MISMATCH,
    PARTIALLY_EVALUATED,
    UNAVAILABLE,
}

enum class PatchLevelScope {
    OS,
    VENDOR,
}

data class PatchLevelComparison(
    val scope: PatchLevelScope,
    val runtimeSource: String,
    val runtimeValue: String,
    val attestedTag: String,
    val attestedValue: String,
    val matches: Boolean,
)

data class PatchLevelConsistencyResult(
    val probeRan: Boolean = false,
    val anomalyKind: PatchLevelConsistencyAnomalyKind = PatchLevelConsistencyAnomalyKind.NOT_RUN,
    val runtimeOsPatchLevel: String? = null,
    val runtimeVendorPatchLevel: String? = null,
    val attestedOsPatchLevel: String? = null,
    val attestedVendorPatchLevel: String? = null,
    val attestedBootPatchLevel: String? = null,
    val comparisons: List<PatchLevelComparison> = emptyList(),
    val unavailableScopes: List<String> = emptyList(),
    val detail: String = "Not run.",
)
