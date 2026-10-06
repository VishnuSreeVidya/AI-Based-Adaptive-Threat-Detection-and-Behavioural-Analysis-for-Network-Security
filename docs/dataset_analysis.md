# Dataset Analysis Report

Source: `IoT_Intrusion.csv` (preserved unmodified, read-only)

## 1. Shape

| Item | Value |
|---|---|
| Rows | 1,048,575 |
| Columns | 47 |
| Exact duplicate rows | 65,556 |
| Rows after de-duplication | 983,019 |

## 2. All column names (47)

1. `flow_duration`
2. `Header_Length`
3. `Protocol Type`
4. `Duration`
5. `Rate`
6. `Srate`
7. `Drate`
8. `fin_flag_number`
9. `syn_flag_number`
10. `rst_flag_number`
11. `psh_flag_number`
12. `ack_flag_number`
13. `ece_flag_number`
14. `cwr_flag_number`
15. `ack_count`
16. `syn_count`
17. `fin_count`
18. `urg_count`
19. `rst_count`
20. `HTTP`
21. `HTTPS`
22. `DNS`
23. `Telnet`
24. `SMTP`
25. `SSH`
26. `IRC`
27. `TCP`
28. `UDP`
29. `DHCP`
30. `ARP`
31. `ICMP`
32. `IPv`
33. `LLC`
34. `Tot sum`
35. `Min`
36. `Max`
37. `AVG`
38. `Std`
39. `Tot size`
40. `IAT`
41. `Number`
42. `Magnitue`
43. `Radius`
44. `Covariance`
45. `Variance`
46. `Weight`
47. `label`

## 3. Data types

| dtype | count | columns |
|---|---|---|
| float64 | 25 | flow-duration group, statistics group, IAT group |
| int64 | 21 | flag counters, protocol indicator flags |
| object | 1 | label |

Note: `Protocol Type` is *not* categorical here - it is stored as a numeric code, so all 46 non-target columns are numeric.

## 4. Missing values

Total missing cells: **0**. Every column is 0.00% missing. This is a pre-cleaned research dataset, so no imputation was required at runtime (median imputation was still implemented and fitted on train only, as a safety net).

## 5. Duplicate rows

65,556 exact duplicate rows (6.25% of the dataset). These were removed because duplicated flows would otherwise inflate class frequencies and bias both training and evaluation metrics. This was verified as justified: the removed rows are byte-identical across all 47 columns, so they carry no additional information.

## 6. Unique-value counts / constant columns

**Highly constant (zero-variance) columns found - 5:**

| column | unique values | value |
|---|---|---|
| `ece_flag_number` | 1 | 0 |
| `cwr_flag_number` | 1 | 0 |
| `Telnet` | 1 | 0 |
| `SMTP` | 1 | 0 |
| `IRC` | 1 | 0 |

These 5 were removed with reason `zero_variance_constant_column` recorded in metadata. They carry no discriminative signal and would produce division-by-zero / scale-of-1 artifacts during scaling.

**Low-cardinality binary columns (2 unique values, retained):** `fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number`, `HTTP`, `HTTPS`, `DNS`, `SSH`, `TCP`, `UDP`, `DHCP`, `ARP`, `ICMP`, `IPv`, `LLC`. These are meaningful binary protocol/flag indicators and were retained.

## 7. Infinite / suspicious values

No `+Inf` or `-Inf` values were found in any numeric column. Values were still guarded with an explicit `replace([inf, -inf], NaN)` step before imputation.

## 8. Numerical vs categorical

| group | count |
|---|---|
| numerical features | 46 |
| categorical features | 0 (label is the target, not a feature) |

Because there are no categorical *input* features, one-hot encoding produced zero new columns. The encoder path is implemented and will activate if categoricals are added later.

## 9. Target column identification

Target column: **`label`**

Identification was data-driven, not assumed: candidate columns were selected by scanning for names containing `label`/`attack`/`class`, then validated by checking cardinality and type. Only `label` matched, with 34 distinct string values and object dtype - the signature of a class label. No competing candidate (e.g. a binary flag column) exists in this dataset.

## 10. Class distribution (34 classes, post-de-duplication)

| label | count | share |
|---|---|---|| DDoS-ICMP_Flood | 137288 | 13.9660% |
| DDoS-UDP_Flood | 121205 | 12.3299% |
| DDoS-TCP_Flood | 92028 | 9.3618% |
| DDoS-SYN_Flood | 86191 | 8.7680% |
| DDoS-PSHACK_Flood | 83914 | 8.5364% |
| DDoS-SynonymousIP_Flood | 78994 | 8.0359% |
| DDoS-RSTFINFlood | 78439 | 7.9794% |
| DoS-UDP_Flood | 74138 | 7.5419% |
| DoS-TCP_Flood | 57493 | 5.8486% |
| DoS-SYN_Flood | 44389 | 4.5156% |
| BenignTraffic | 24476 | 2.4899% |
| Mirai-greeth_flood | 21817 | 2.2194% |
| Mirai-udpplain | 20166 | 2.0514% |
| Mirai-greip_flood | 16746 | 1.7035% |
| DDoS-ICMP_Fragmentation | 10216 | 1.0392% |
| MITM-ArpSpoofing | 7019 | 0.7140% |
| DDoS-UDP_Fragmentation | 6431 | 0.6542% |
| DDoS-ACK_Fragmentation | 6429 | 0.6540% |
| DNS_Spoofing | 4034 | 0.4104% |
| Recon-HostDiscovery | 3007 | 0.3059% |
| Recon-OSScan | 2225 | 0.2263% |
| Recon-PortScan | 1863 | 0.1895% |
| DoS-HTTP_Flood | 1680 | 0.1709% |
| VulnerabilityScan | 809 | 0.0823% |
| DDoS-HTTP_Flood | 626 | 0.0637% |
| DDoS-SlowLoris | 493 | 0.0502% |
| DictionaryBruteForce | 324 | 0.0330% |
| BrowserHijacking | 140 | 0.0142% |
| SqlInjection | 122 | 0.0124% |
| CommandInjection | 105 | 0.0107% |
| Backdoor_Malware | 76 | 0.0077% |
| XSS | 72 | 0.0073% |
| Recon-PingSweep | 41 | 0.0042% |
| Uploading_Attack | 23 | 0.0023% |
## 11. Attack-category structure

The dataset provides:

- **Multiclass attack labels** - 34 granular attack-type labels (e.g. `DDoS-SYN_Flood`, `Mirai-greeth_flood`, `SqlInjection`).
- **Attack categories** - labels are name-prefixed by family (`DDoS-`, `DoS-`, `Mirai-`), so a coarse category can be derived by string prefix, but this dataset ships no explicit category column.
- **Binary benign/malicious** - no explicit binary column exists. `BenignTraffic` (24,476 rows, ~2.49%) is the single benign class, so a binary target must be *derived* (label == BenignTraffic -> 0 else 1). This derivation is intentionally NOT done in Phase 2; it is a modelling decision for a later phase.
- **Network/flow features** - yes: flow duration, header length, protocol type, rates, TCP flag counters, application-protocol indicators, packet-size statistics, inter-arrival-time features, and CID-derived behaviour features (Number, Magnitue, Radius, Covariance, Variance).
- **IP addresses** - no raw source/destination IP columns. Host identity is abstracted into the CID-style aggregate features, which is appropriate for a privacy-preserving research dataset.

## 12. Preprocessing decisions

| decision | rationale |
|---|---|
| Drop 65,556 exact duplicates | avoids inflating class frequency and skewing metrics; rows are byte-identical |
| Drop 5 zero-variance columns | no signal; scaling artifacts |
| No categorical encoding needed | zero categorical input features |
| StandardScaler on 41 features | flow features span many orders of magnitude |
| Fit scaler on TRAIN ONLY | prevents validation/test leakage |
| Median imputation fitted on TRAIN ONLY | leakage-safe safety net; no-op on this data |
| Stratified split | severe imbalance (34 classes, smallest class = 3 rows) |

## 13. Split result

| split | rows | features |
|---|---|---|
| train | 688,113 | 41 |
| validation | 147,453 | 41 |
| test | 147,453 | 41 |

Random seed: **42**. Split ratios: 70 / 15 / 15. Stratified by `label`.

Features before preprocessing: **46**. After preprocessing: **41**.

## 14. Leakage controls

- Scaler and imputer are fitted on `X_train` only; `val`/`test` are transformed via `transform()`.
- Constant-column *detection* uses full-data cardinality, but that derives no fitted numeric transformation, so no statistical information crosses the split boundary.
- Verified by `test_preprocessing_does_not_leak_val_test_information`, which recomputes the split independently and asserts the saved scaler's `mean_`/`scale_` equal train statistics and do NOT equal full-dataset statistics.
