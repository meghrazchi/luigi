//! The model pins and the fixed `llama-server` settings, bundled with `include_str!`
//! (ADR-0069 b, c).
//!
//! `sandbox-images/model-pins.toml` and the `[llama_server]` table of
//! `sandbox-images/model-rootfs.toml` are the build script's inputs. The host bundles both so it
//! can check a model image against them: the model and `llama.cpp` it holds, the licences and
//! the exact `llama-server` argument list. Only the fields the host checks are read here; the
//! build script validates the whole files. The files are separate from `pins.toml`, so a model
//! change does not invalidate guest-agent images.

use luigi_core::execution::guest_routing::LimitsProfile;
use serde::Deserialize;

use super::sha256::{Sha256Digest, sha256_bytes};

/// The bundled `sandbox-images/model-pins.toml`.
pub const BUNDLED_MODEL_PINS_TOML: &str =
    include_str!("../../../../sandbox-images/model-pins.toml");

/// The bundled `sandbox-images/model-rootfs.toml` (its `[llama_server]` table is read).
pub const BUNDLED_MODEL_RECIPE_TOML: &str =
    include_str!("../../../../sandbox-images/model-rootfs.toml");

/// The licences a model or `llama.cpp` may have (ADR-0069 a), as in the build script.
pub const ALLOWED_MODEL_LICENSES: [&str; 2] = ["Apache-2.0", "MIT"];

/// Where the weights drive is mounted in the model guest.
pub const WEIGHTS_MOUNT_POINT: &str = "/models";

/// The weights file inside the weights drive.
const WEIGHTS_FILE_IN_DRIVE: &str = "model.gguf";

/// The `llama-server` binary inside the model guest.
const LLAMA_SERVER_GUEST_PATH: &str = "/usr/bin/llama-server";

/// The user and group `llama-server` runs as in the model guest.
pub const LLAMA_SERVER_UID: u32 = 65_534;

/// The most agent sessions a guest serves (the agent's `--sessions` range).
pub const MAX_AGENT_SESSIONS: u8 = 16;

/// Why the bundled model pins or recipe cannot be used.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::model_pins::ModelPinsError;
///
/// let error = ModelPinsError::LicenseNotAllowed { field: "model", license: "GPL-3.0".to_owned() };
/// assert!(error.to_string().contains("GPL-3.0"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelPinsError {
    /// A file does not parse.
    #[error("sandbox-images/{file} is malformed: {message}; fix it and rebuild Luigi")]
    Malformed {
        /// The file.
        file: &'static str,
        /// The parser message.
        message: String,
    },
    /// A pinned licence is not allowed.
    #[error(
        "sandbox-images/model-pins.toml: {field} has licence {license}, which is not Apache-2.0 \
         or MIT (ADR-0069 a); pin another artifact"
    )]
    LicenseNotAllowed {
        /// The table.
        field: &'static str,
        /// The licence.
        license: String,
    },
    /// The `[llama_server]` table breaks a rule the host relies on.
    #[error("sandbox-images/model-rootfs.toml: [llama_server] {message}; fix the recipe")]
    InvalidSettings {
        /// What is wrong.
        message: String,
    },
}

/// The pinned model, as far as the host checks it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ModelPin {
    /// The model ID.
    pub id: String,
    /// The publisher's repository.
    pub repository: String,
    /// The pinned revision.
    pub revision: String,
    /// The SHA-256 of the weights file.
    pub sha256: Sha256Digest,
    /// The size of the weights file.
    pub size_bytes: u64,
    /// The SPDX licence ID.
    pub spdx_license: String,
}

/// The pinned `llama.cpp`, as far as the host checks it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LlamaCppPin {
    /// The release version.
    pub version: String,
    /// The release commit.
    pub commit: String,
    /// The SPDX licence ID.
    pub spdx_license: String,
}

/// The parts of `model-pins.toml` the host checks.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::model_pins::ModelPins;
///
/// let pins = ModelPins::bundled()?;
/// assert_eq!(pins.model.spdx_license, "Apache-2.0");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ModelPins {
    /// The model weights.
    pub model: ModelPin,
    /// The inference server source.
    pub llama_cpp: LlamaCppPin,
}

impl ModelPins {
    /// Parses model pins and checks their licences.
    ///
    /// # Errors
    ///
    /// Returns [`ModelPinsError::Malformed`] or [`ModelPinsError::LicenseNotAllowed`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::model_pins::ModelPins;
    ///
    /// assert!(ModelPins::parse("not toml [").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, ModelPinsError> {
        let pins: Self = toml::from_str(text).map_err(|error| ModelPinsError::Malformed {
            file: "model-pins.toml",
            message: error.message().to_owned(),
        })?;
        for (field, license) in [
            ("model", &pins.model.spdx_license),
            ("llama_cpp", &pins.llama_cpp.spdx_license),
        ] {
            if !ALLOWED_MODEL_LICENSES.contains(&license.as_str()) {
                return Err(ModelPinsError::LicenseNotAllowed {
                    field,
                    license: license.clone(),
                });
            }
        }
        Ok(pins)
    }

    /// The bundled model pins.
    ///
    /// # Errors
    ///
    /// See [`ModelPins::parse`].
    ///
    /// # Examples
    ///
    /// See [`ModelPins`].
    pub fn bundled() -> Result<Self, ModelPinsError> {
        Self::parse(BUNDLED_MODEL_PINS_TOML)
    }
}

/// The SHA-256 of the bundled `model-pins.toml` bytes, as recorded in `model-image.json`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::model_pins::bundled_model_pins_sha256;
///
/// assert_eq!(bundled_model_pins_sha256().to_hex().len(), 64);
/// ```
#[must_use]
pub fn bundled_model_pins_sha256() -> Sha256Digest {
    sha256_bytes(BUNDLED_MODEL_PINS_TOML.as_bytes())
}

/// The fixed `llama-server` settings of the model image recipe.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::model_pins::LlamaServerSettings;
///
/// let settings = LlamaServerSettings::bundled()?;
/// assert_eq!(settings.threads, 4);
/// assert!(settings.argv().contains(&"--no-webui".to_owned()));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlamaServerSettings {
    /// N: parallel slots, agent sessions of the model guest and per-target concurrency.
    pub parallel: u8,
    /// CPU threads; equal to the vCPUs of the `model-server` limits profile.
    pub threads: u8,
    /// Context tokens per slot.
    pub ctx_per_slot: u32,
    /// The server-side cap on generated tokens.
    pub max_predict: u32,
    /// The port on the guest's own loopback.
    pub port: u16,
}

/// The recipe file, of which only `[llama_server]` is read.
#[derive(Deserialize)]
struct ModelRecipe {
    llama_server: LlamaServerSettings,
}

impl LlamaServerSettings {
    /// Parses the `[llama_server]` table of a model recipe and checks it.
    ///
    /// # Errors
    ///
    /// Returns [`ModelPinsError::Malformed`] when the table is missing or wrong, and
    /// [`ModelPinsError::InvalidSettings`] when `parallel` is outside 1 to 16 or `threads`
    /// differs from the vCPUs of the `model-server` profile.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::model_pins::LlamaServerSettings;
    ///
    /// assert!(LlamaServerSettings::parse("kind = 'model-server'").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, ModelPinsError> {
        let recipe: ModelRecipe =
            toml::from_str(text).map_err(|error| ModelPinsError::Malformed {
                file: "model-rootfs.toml",
                message: error.message().to_owned(),
            })?;
        let settings = recipe.llama_server;
        if settings.parallel == 0 || settings.parallel > MAX_AGENT_SESSIONS {
            return Err(ModelPinsError::InvalidSettings {
                message: format!(
                    "parallel is {}, but it must be 1 to {MAX_AGENT_SESSIONS}",
                    settings.parallel
                ),
            });
        }
        let vcpus = LimitsProfile::ModelServer.limits().vcpu_count;
        if settings.threads != vcpus {
            return Err(ModelPinsError::InvalidSettings {
                message: format!(
                    "threads is {}, but the model-server limits profile has {vcpus} vCPUs",
                    settings.threads
                ),
            });
        }
        Ok(settings)
    }

    /// The bundled recipe settings.
    ///
    /// # Errors
    ///
    /// See [`LlamaServerSettings::parse`].
    ///
    /// # Examples
    ///
    /// See [`LlamaServerSettings`].
    pub fn bundled() -> Result<Self, ModelPinsError> {
        Self::parse(BUNDLED_MODEL_RECIPE_TOML)
    }

    /// The exact argument list PID 1 runs, as `llama_server_command` in the build script.
    ///
    /// # Examples
    ///
    /// See [`LlamaServerSettings`].
    #[must_use]
    pub fn argv(&self) -> Vec<String> {
        let threads = self.threads.to_string();
        let context = u64::from(self.parallel).saturating_mul(u64::from(self.ctx_per_slot));
        [
            LLAMA_SERVER_GUEST_PATH,
            "--model",
            &format!("{WEIGHTS_MOUNT_POINT}/{WEIGHTS_FILE_IN_DRIVE}"),
            "--host",
            "127.0.0.1",
            "--port",
            &self.port.to_string(),
            "--parallel",
            &self.parallel.to_string(),
            "--ctx-size",
            &context.to_string(),
            "--threads",
            &threads,
            "--threads-batch",
            &threads,
            "--n-predict",
            &self.max_predict.to_string(),
            // Weights read into memory, never evicted from a page cache (ADR-0074). The pinned
            // release has no `--no-mmap`; `none` is its "no special loading mode".
            "--load-mode",
            "none",
            // No prompt cache in RAM; the pinned release keeps up to 8 GiB otherwise, even with
            // `--no-cache-prompt` (ADR-0069, ADR-0074).
            "--cache-ram",
            "0",
            "--jinja",
            "--no-webui",
            "--no-cache-prompt",
            "--cache-reuse",
            "0",
            "--no-slots",
            "--offline",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_pins_match_the_local_model_the_run_profile_records() {
        use luigi_core::execution::run_model::{
            LOCAL_MODEL_ID, LOCAL_MODEL_PARALLEL_ATTEMPTS, LOCAL_MODEL_SHA256,
        };

        let pins = ModelPins::bundled().unwrap();
        let settings = LlamaServerSettings::bundled().unwrap();

        assert_eq!(pins.model.id, LOCAL_MODEL_ID);
        assert_eq!(pins.model.sha256.to_hex(), LOCAL_MODEL_SHA256);
        assert_eq!(
            u32::from(settings.parallel),
            LOCAL_MODEL_PARALLEL_ATTEMPTS.get()
        );
    }

    const PINS: &str = r#"
schema_version = 1
[llama_cpp]
version = "1.2.0"
commit = "abc"
spdx_license = "MIT"
[model]
id = "m"
repository = "r"
revision = "v"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
size_bytes = 5
spdx_license = "Apache-2.0"
"#;

    fn recipe(parallel: u8, threads: u8) -> String {
        format!(
            "kind = 'model-server'\n[llama_server]\nparallel = {parallel}\nthreads = {threads}\n\
             ctx_per_slot = 4096\nmax_predict = 512\nport = 8080\n"
        )
    }

    #[test]
    fn model_pins_bundled_file_parses_with_allowed_licences() {
        let pins = ModelPins::bundled().unwrap();

        assert_eq!(pins.model.id, "qwen2.5-0.5b-instruct-q4_k_m");
        assert_eq!(pins.llama_cpp.spdx_license, "MIT");
        assert_eq!(
            bundled_model_pins_sha256(),
            sha256_bytes(BUNDLED_MODEL_PINS_TOML.as_bytes())
        );
    }

    #[test]
    fn model_pins_parse_with_extra_tables_reads_only_the_checked_fields() {
        let pins = ModelPins::parse(PINS).unwrap();

        assert_eq!(pins.model.size_bytes, 5);
        assert_eq!(pins.llama_cpp.commit, "abc");
    }

    #[test]
    fn model_pins_parse_with_a_disallowed_licence_is_refused() {
        for (field, text) in [
            ("model", PINS.replace("Apache-2.0", "GPL-3.0")),
            ("llama_cpp", PINS.replace("\"MIT\"", "\"GPL-3.0\"")),
        ] {
            let error = ModelPins::parse(&text).unwrap_err();

            assert_eq!(
                error,
                ModelPinsError::LicenseNotAllowed {
                    field,
                    license: "GPL-3.0".to_owned()
                }
            );
        }
    }

    #[test]
    fn model_pins_parse_with_garbage_is_malformed() {
        let error = ModelPins::parse("[model]\nid = 1").unwrap_err();

        assert!(matches!(
            error,
            ModelPinsError::Malformed {
                file: "model-pins.toml",
                ..
            }
        ));
        assert!(error.to_string().contains("rebuild Luigi"));
    }

    #[test]
    fn llama_server_settings_bundled_recipe_gives_the_fixed_argument_list() {
        let settings = LlamaServerSettings::bundled().unwrap();

        assert_eq!(
            settings.argv().join(" "),
            "/usr/bin/llama-server --model /models/model.gguf --host 127.0.0.1 --port 8080 \
             --parallel 2 --ctx-size 8192 --threads 4 --threads-batch 4 --n-predict 512 \
             --load-mode none --cache-ram 0 --jinja --no-webui --no-cache-prompt --cache-reuse 0 --no-slots --offline"
        );
    }

    #[test]
    fn llama_server_settings_parallel_outside_one_to_sixteen_is_refused() {
        for parallel in [0, 17] {
            let error = LlamaServerSettings::parse(&recipe(parallel, 4)).unwrap_err();

            assert!(error.to_string().contains("must be 1 to 16"), "{error}");
        }
    }

    #[test]
    fn llama_server_settings_threads_other_than_the_profile_vcpus_are_refused() {
        let error = LlamaServerSettings::parse(&recipe(4, 8)).unwrap_err();

        assert!(error.to_string().contains("4 vCPUs"), "{error}");
    }

    #[test]
    fn llama_server_settings_without_the_table_is_malformed() {
        let error = LlamaServerSettings::parse("kind = 'model-server'").unwrap_err();

        assert!(matches!(
            error,
            ModelPinsError::Malformed {
                file: "model-rootfs.toml",
                ..
            }
        ));
    }
}
