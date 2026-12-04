# UAV Cybersecurity SOC — PX4, Wazuh & Machine Learning

Drone intrusion detection research using PX4/Gazebo simulation, MAVLink attack experiments, Wazuh SIEM monitoring and machine learning. This is the public, privacy-edited assignment repository.

[Read the public report](docs/UAV_SOC_Report_Public.pdf) · [Completed public notebook](notebooks/Research_Reproduction_Public.ipynb) · [SIEM vs. ML comparison](results/SIEM_vs_ML_All_Selected_Attacks.csv)

## Four modules

1. **Simulation:** PX4 SITL with Gazebo X500, MAVLink telemetry and QGroundControl.
2. **Controlled lab experiments:** passive telemetry observation, landing-command injection, GPS input, command replay and bounded local UDP flooding.
3. **SIEM:** Wazuh rules for visibility/rate checks and a separately dated evaluation of actual retained attack PCAPs.
4. **ML:** TSLT training in Colab, research evaluation and deployment on newly captured PX4 traffic.

## Measured results

| Evaluation | Accuracy | F1 |
|---|---:|---:|
| Research multiclass | 99.9029% | 95.5014% macro |
| Research binary | 99.9997% | 99.9997% macro |
| Capture-separated research binary | 99.9829% | 99.9825% macro |
| Actual UAV live batches | 89.0% | 0% attack class |

The live experiment had TN=1,068, FP=0, FN=132 and TP=0 at threshold 0.5. Strong research performance **did not transfer** to actual PX4 attack traffic. Research and UAV results must be reported separately.

On 26 November, a separate **post-capture** SIEM evaluation produced 47 matching Manager/Indexer records: 26 baseline observations, 1 landing-command flag, 14 GPS-input flags, 3 unexpected-peer command flags and 3 empty-UDP flood flags. These records are not independent trials or a SIEM accuracy score. No attacks or model training were rerun for that evaluation.

Fresh telemetry verified HEARTBEAT, ATTITUDE, GPS_RAW_INT, GLOBAL_POSITION_INT and HIGHRES_IMU. Native RAW_IMU was unsupported in the installed PX4 build; HIGHRES_IMU is not relabelled as RAW_IMU.

## Publication status

All 41 files in the prepared privacy-reviewed public set have been uploaded. The six final files were added individually, followed by this README update. Private screenshots, raw captures, account exports and live credentials remain excluded.

## Project structure

- `docs/`: sanitized public report. Eighteen desktop/network screenshots are withheld; thirteen reviewed technical figures remain.
- `src/Module1_UAV_Simulation/`: launcher for an existing PX4 installation.
- `src/Module2_Attack_Scripts/`: selected local lab command, GPS, replay, observation and bounded flood scripts.
- `src/Module3_SIEM/`: rule definitions, Zeek rate enrichment and agent setup helper.
- `src/Module4_ML_Deployment/`: feature adapter, inference, receive-only monitor and requirements. Portable model weights, preprocessing metadata, saved equivalence results and upstream extraction files are included.
- `src/Module4_ML_Training/`: the capture-separated training supplement, used in the notebook's established context.
- `src/validation/`: receive-only telemetry verification helper and Manager JSON localfile snippet.
- `notebooks/`: privacy-edited executed notebook; archive passwords must be supplied locally.
- `results/`: research comparison, actual UAV per-attack ML results, SIEM comparison, post-capture SIEM summary and telemetry summary.

## Reproduction scope

This is research source, not a one-command installer. The simulation launcher expects an existing `~/PX4-Autopilot` checkout. The deployment monitor expects local PX4 traffic, capture privileges, its `requirements.txt`, the included portable models and official extractor. Training uses the public ISOT feature dataset; the dataset is not redistributed here. Supply the archive password locally as the `ISOT_ARCHIVE_PASSWORD` environment variable before running the notebook dataset-download cell. Agent setup requires your own Manager address and enrollment secret. Paths and documentation addresses have been generalized for publication. Do not interpret redacted paths as exact original deployment paths.

The live monitoring entry point is `src/Module4_ML_Deployment/monitor_live.py`. It collects finite receive-only batches and sends no flight or attack commands. Capture gaps and domain shift remain documented limitations. No software or attack script is automatically executed by this repository.

The helper `verify_ml_rules.py` expects a local Wazuh Docker Compose installation at its documented relative path; that private deployment and its secrets are not included. The ML routing XML repeats rule IDs 100301/100302 from the Module 3 XML: merge rules or choose the relevant definitions rather than loading both complete files unchanged. Telemetry verification expects an existing PX4 checkout, virtual environment and local result-export mount. Adapt these environment-specific paths before use.

## Limits and evidence provenance

The original experiments ran on 21 November 2026. Later source inspection, fresh telemetry verification and post-capture SIEM evaluation are dated separately on 26 November. Landing/GPS rules require operator context; the unexpected-peer rule is not proof of replay freshness; empty UDP signatures do not establish a service outage; passive eavesdropping has no added-packet signature. Research preprocessing and split limitations are documented in the report.

The full private submission, personal screenshots, raw PCAPs, detailed host inventories, credentials, certificates and account exports are intentionally excluded. This public repository is not a substitute for all private marking evidence. The public notebook retains recorded numerical outputs with privacy edits; the private project models were unchanged. The portable model weights and preprocessing metadata are included without retraining.

## Research sources and attribution

- [University of Victoria ISOT drone datasets](https://onlineacademiccommunity.uvic.ca/isot/2024/12/05/drone-datasets/)
- [Official ISOT feature extraction repository](https://github.com/isot-lab/Drone-Anomaly-Detection-Dataset-and-Unsupervised-Machine-Learning): the feature adapter expects this upstream implementation; see its terms.
- [TSLT-Net author implementation](https://github.com/Alamgir-JUST/TSLT-Net)
- [Research article](https://www.nature.com/articles/s41598-026-45063-6)

No blanket license is granted over third-party research materials. Consult the respective upstream licenses and dataset terms.
