# AOSPGenKeyBox

**AOSP-like Keybox Generator** - Generates Android Keystore attestation keyboxes with proper CA hierarchy and ASN.1 KeyDescription extension.  
(OID 1.3.6.1.4.1.11129.2.1.17)

## Features

- Generates 1-, 2-, and 3-certificate chains  
- Generates an RKP-style 4-certificate chain (leaf → CA3 → CA2 → root, EC only, short-lived)  
- Full CA hierarchy: Root → Intermediate → Leaf  
- ECDSA (P-256) and RSA (2048) keypairs  
- KeyDescription ASN.1 structure injection  
- Timestamped IST (Asia/Kolkata) folders with minimal essential files only  
- Comprehensive logging (`generation.log` per chain)  

## Output Files (per chain)

```
202*-*-IST-aosp-chainX/
├── keybox.xml                 # Main attestation keybox
├── ecPrivateKey.pem           # EC leaf private key
├── rsaPrivateKey.pem          # RSA leaf private key  
├── ecCert_1.pem               # EC leaf certificate
├── ecCert_2.pem               # EC intermediate
├── ecCert_3.pem               # EC root
├── rsaCert_1.pem              # RSA leaf certificate
├── rsaCert_2.pem              # RSA intermediate
├── rsaCert_3.pem              # RSA root
├── generation.log             # Detailed logs
└── openssl_aosp.cnf           # Generated config
```

The RKP-style chain (`*-aosp-chain4`) has a different layout:

```
202*-*-IST-aosp-chain4/
├── keybox.xml                 # EC-only keybox, 4 certificates
├── ecPrivateKey.pem           # Device key (14-day validity)
├── ecCert_1.pem               # Leaf, issued by Test RKP CA3
├── ecCert_2.pem               # Test RKP CA3 (70 days)
├── ecCert_3.pem               # Test RKP CA2 (400 days)
├── ecCert_4.pem               # Test RKP Attestation Root (self-signed)
├── generation.log
└── openssl_aosp.cnf
```

The root is self-signed and named as a test root: the chain verifies against
nothing but itself, and is meant for exercising a verifier you control.

The `chain4` leaf also carries the RKP provisioning-information extension
(`1.3.6.1.4.1.11129.2.1.30`, CBOR) with a test vendor, followed by the
KeyDescription extension (`1.3.6.1.4.1.11129.2.1.17`), matching the layout a
real RKP chain uses.

## Prerequisites

Install dependencies via:

```
pip install -r requirements.txt
```

*Required software:*

- `openssl` (version 1.1.1+ required)

*Optional Python packages:*

- `lxml` and `pyasn1` (for XML validation and KeyDescription ASN.1 encoding)

## Required Files

- `openssl_aosp.cnf` - OpenSSL config file, placed in the same directory as the script.  
- `prettify_xml.py` - XML formatting helper script.

## Usage

Run interactively (prompts for Enter key to exit):

```
python3 aosp_keybox_generator.py
```

For CI/CD pipelines, disable prompt with:

```
CI=true python3 aosp_keybox_generator.py
```

## Expected Console Output

```
AOSP Keybox Generator v2.1
Generating attestation keyboxes...
[INFO] Requires openssl_aosp.cnf in script directory
[OK] Chain 1 complete: 202*-*-IST-aosp-chainX
[OK] Chain 2 complete: 202*-*-IST-aosp-chainX  
[OK] Chain 3 complete: 202*-*-IST-aosp-chainX

Output locations:
  • 202*-*-IST-aosp-chainX
  • 202*-*-IST-aosp-chainX
  • 202*-*-IST-aosp-chainX
```

## Keybox Structure

Generated `keybox.xml` follows Android Open Source Project (AOSP) format:

```xml
<?xml version="1.0"?>
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="rVwy78oa55xj">
    <Key algorithm="ecdsa">...</Key>
    <Key algorithm="rsa">...</Key>
  </Keybox>
</AndroidAttestation>
```

## ⚠️ Important Notes

- **TEST ONLY** - Template code; not production or real device keyboxes.  
- Fails Google Play Integrity validation (not signed by Google).  
- Intended for Android Keystore attestation development/testing.  
- DeviceID is random per run (6-12 characters).  

## Troubleshooting

| Issue                      | Solution                                   |
|----------------------------|--------------------------------------------|
| `OpenSSL not found`        | Install OpenSSL or add it to your PATH.   |
| `openssl_aosp.cnf missing` | Place `openssl_aosp.cnf` in script directory. |
| XML validation warnings    | Install `lxml`: `pip install lxml`         |
| Missing KeyDescription     | Install `pyasn1`: `pip install pyasn1`     |

## Automation / CI Integration Example

```
- name: Generate AOSP keyboxes
  run: |
    CI=true python3 aosp_keybox_generator.py
    ls -la *-aosp-chain*
  shell: bash
```

## License

This project is licensed under the **GPLv3** License. See [LICENSE](./LICENSE) for details.
