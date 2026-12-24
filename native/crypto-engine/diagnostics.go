package main

import (
	"runtime"
	"runtime/debug"
)

// This is an engine-owned implementation inventory, not an interoperability or
// certification result. Tests compare the commands to the actual dispatcher.
func engineCapabilities() map[string]any {
	dependency := "unavailable"
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range build.Deps {
			if dep.Path == "github.com/emmansun/gmsm" {
				dependency = dep.Version
				if dep.Replace != nil {
					dependency = dep.Replace.Version
				}
			}
		}
	}
	return map[string]any{
		"schemaVersion": 1, "engine": "gmsm", "dependencyVersion": dependency,
		"sourceExtensions":    "controlled-request-local-observers-20261024",
		"observedMLKEMSource": "Go go1.26.8 FIPS203 reference with request-owned observers; not the Go validated FIPS module",
		"goVersion":           runtime.Version(), "os": runtime.GOOS, "architecture": runtime.GOARCH,
		"commands": []string{"selfTest", "engineCapabilities", "ocspVerify", "pqcInspect", "pqcGenerate", "pqcSign", "pqcVerify", "standardContainer2026", "timestampVerify2025", "sm2CollaborativeDemo", "mlkemGenerate", "mlkemEncapsulate", "mlkemDecapsulate", "zucAuthSeal", "zucAuthOpen", "zucCrypt", "zucMac", "sm9GenerateMaster", "sm9GenerateUser", "sm9Sign", "sm9Verify", "sm9Encrypt", "sm9Decrypt", "sm9Wrap", "sm9Unwrap", "sm9Agreement", "sm2Agreement", "sm2AuthSeal", "sm2AuthOpen", "pkcs7Sign", "pkcs7Verify", "cmsEnvelopedDecrypt", "datagramPremasterDecrypt", "datagramAgreement"},
		"parameterSets": map[string]any{
			"ML-KEM":  []string{"ML-KEM-768", "ML-KEM-1024"},
			"ZUC":     []string{"ZUC-128", "ZUC-256", "ZUC-128-GXM", "ZUC-128-MUR"},
			"SM2协同演示": []string{"sm2-consultation", "mobile-consultation"},
		},
		"scope": "Implemented command inventory. Run selfTest separately; neither command availability nor self-test is independent interoperability or certification.",
	}
}
