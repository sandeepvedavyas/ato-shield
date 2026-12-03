# JUnit summary

Source: `./gradlew clean build` on 2026-12-03. XML is in [junit-xml/](junit-xml/). The HTML report is in [junit-html/index.html](junit-html/index.html).

| Class | Tests | Failed | Errors | Skipped | Class time (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `com.atoshield.AiSafetyTests` | 4 | 0 | 0 | 0 | 0.356 |
| `com.atoshield.DefenseIT` | 5 | 0 | 0 | 0 | 4.129 |
| `com.atoshield.IncidentPolicyTests` | 5 | 0 | 0 | 0 | 0.004 |
| `com.atoshield.PasswordTests` | 2 | 0 | 0 | 0 | 0.158 |
| `com.atoshield.PolicyTests` | 10 | 0 | 0 | 0 | 0.029 |
| **Total** | **26** | **0** | **0** | **0** | **4.676** |

No test was skipped, ignored, or retried. The class time column is the JUnit suite time. Container startup for `DefenseIT` is mostly outside those numbers; the Gradle task log is [gradle-build.txt](gradle-build.txt). Wall clock for `./gradlew clean build` was 41 seconds, and the build exited 0.

## Tests

| Class | Test | Result | Time (s) |
| --- | --- | --- | ---: |
| `com.atoshield.AiSafetyTests` | `incidentSummaryIgnoresUntrustedInstructions()` | passed | 0.304 |
| `com.atoshield.AiSafetyTests` | `delimiterBreakoutIsStripped()` | passed | 0.016 |
| `com.atoshield.AiSafetyTests` | `unknownModelFieldsAreRejectedAndFallbackStillFlags()` | passed | 0.028 |
| `com.atoshield.AiSafetyTests` | `injectionCannotClearAFraudHeuristic()` | passed | 0.004 |
| `com.atoshield.DefenseIT` | `listingBurstRequiresStepUp()` | passed | 1.734 |
| `com.atoshield.DefenseIT` | `stuffingAndPairLimitsDoNotLockTheDealerOut()` | passed | 0.474 |
| `com.atoshield.DefenseIT` | `rejectsPwnedPasswordsAndKeepsArgon2()` | passed | 0.012 |
| `com.atoshield.DefenseIT` | `foreignLoginStepsUpAndMoneyMovementStaysHeld()` | passed | 1.052 |
| `com.atoshield.DefenseIT` | `incidentPatternsHoldTheDealerAccount()` | passed | 0.852 |
| `com.atoshield.IncidentPolicyTests` | `cidrAllowListIsPrefixBased()` | passed | 0.002 |
| `com.atoshield.IncidentPolicyTests` | `keyUsePolicyRevokesOnNewCountryButNotOnIpMiss()` | passed | 0.001 |
| `com.atoshield.IncidentPolicyTests` | `xssSignalAndSanitizerKeepSafeText()` | passed | 0.001 |
| `com.atoshield.IncidentPolicyTests` | `secretPatternsIgnoreDemoKeys()` | passed | 0.000 |
| `com.atoshield.IncidentPolicyTests` | `unknownDeviceCannotRevokeOwnerSession()` | passed | 0.000 |
| `com.atoshield.PasswordTests` | `argon2RoundTripAndBcryptStillVerifies()` | passed | 0.157 |
| `com.atoshield.PasswordTests` | `productionDefaultsStayOnArgon2idCost()` | passed | 0.001 |
| `com.atoshield.PolicyTests` | `stuffingBlocksTheIpButManyIpsOnlyForceStepUp()` | passed | 0.000 |
| `com.atoshield.PolicyTests` | `hibpParserIgnoresPaddingAndRemoteSendsAddPadding()` | passed | 0.024 |
| `com.atoshield.PolicyTests` | `sameDeviceInHomeCityIsAllowed()` | passed | 0.001 |
| `com.atoshield.PolicyTests` | `ibanChecksumAndPriceDrop()` | passed | 0.000 |
| `com.atoshield.PolicyTests` | `pwnedPasswordForcesStepUpWithoutALockoutDecision()` | passed | 0.001 |
| `com.atoshield.PolicyTests` | `passkeyIsOfferedWhenEnrolledAndCanBeRequired()` | passed | 0.000 |
| `com.atoshield.PolicyTests` | `progressiveDelayStaysOnThePairAndIsCapped()` | passed | 0.000 |
| `com.atoshield.PolicyTests` | `homeCityToRemoteRegionIsImpossibleAMinuteLater()` | passed | 0.001 |
| `com.atoshield.PolicyTests` | `auditChainDetectsATamperedPayload()` | passed | 0.000 |
| `com.atoshield.PolicyTests` | `accountCounterDoesNotHardLockBelowTheCeiling()` | passed | 0.000 |

