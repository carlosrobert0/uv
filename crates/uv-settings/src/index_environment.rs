use std::collections::{BTreeMap, BTreeSet};
use std::env;

use thiserror::Error;
use uv_distribution_types::{
    Index, IndexLocations, IndexName, IndexUrl, Origin, ProxyIndex, ProxyIndexConfigError,
};
use uv_pep508::VerbatimUrl;
use uv_redacted::policy::Stripped;
use uv_redacted::{SafeUrl, SafeUrlError};
use uv_static::{EnvVars, InvalidEnvironmentVariable, parse_boolish_environment_variable};

use crate::{Combine, EnvironmentOptions, IndexOptions, ResolverInstallerOptions};

/// Errors identify the setting without echoing values that may contain credentials.
#[derive(Debug, Error)]
pub enum IndexSettingsError {
    #[error(transparent)]
    Environment(#[from] InvalidEnvironmentVariable),
    #[error(transparent)]
    Proxy(#[from] ProxyIndexConfigError),
    #[error("`{0}` must be valid UTF-8")]
    NotUnicode(String),
    #[error("Expected `name=URL` in `UV_PROXY_INDEX`")]
    InvalidProxy,
    #[error("Expected a valid proxy name in `UV_PROXY_INDEX`")]
    InvalidName,
    #[error("Invalid upstream index in `{0}`")]
    InvalidTarget(String, #[source] ProxyIndexConfigError),
    #[error("Proxy index `{0}` is missing required setting `{1}`")]
    MissingSetting(IndexName, String),
    #[error("Invalid URL in `{0}`")]
    InvalidUrl(String, #[source] SafeUrlError),
    #[error(
        "Ambiguous URL authority in `{0}`. Percent-encode special characters in the username and password"
    )]
    AmbiguousAuthority(String),
    #[error("Upstream indexes `{0}` and `{1}` share the environment variable `{2}`")]
    AmbiguousName(IndexName, IndexName, String),
}

fn index_env_var(key: &str) -> Result<Option<String>, IndexSettingsError> {
    match env::var(key) {
        Ok(value) => Ok((!value.is_empty()).then_some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(IndexSettingsError::NotUnicode(key.to_owned())),
    }
}

fn parse_url(key: &str, value: &str) -> Result<SafeUrl<Stripped>, IndexSettingsError> {
    let url = SafeUrl::parse(value).map_err(|err| match err {
        SafeUrlError::Url(_) => IndexSettingsError::InvalidUrl(key.to_owned(), err),
        SafeUrlError::AmbiguousAuthority(_) => {
            IndexSettingsError::AmbiguousAuthority(key.to_owned())
        }
    })?;
    Ok(url.with_policy(Stripped))
}

/// Parse proxy declarations and their companions before upstream indexes are known.
pub(super) fn proxy_indexes_from_env() -> Result<Option<Vec<ProxyIndex>>, IndexSettingsError> {
    let Some(value) = index_env_var(EnvVars::UV_PROXY_INDEX)? else {
        return Ok(None);
    };
    let mut proxies = Vec::new();
    for entry in value.split_whitespace() {
        let (name, url) = entry
            .split_once('=')
            .filter(|(name, url)| !name.is_empty() && !url.is_empty())
            .ok_or(IndexSettingsError::InvalidProxy)?;
        let name: IndexName = name.parse().map_err(|_| IndexSettingsError::InvalidName)?;
        let url = VerbatimUrl::from_url(parse_url(EnvVars::UV_PROXY_INDEX, url)?);

        let env_name = name.to_env_var();
        let required = |key: &str| {
            index_env_var(key)?
                .ok_or_else(|| IndexSettingsError::MissingSetting(name.clone(), key.to_owned()))
        };
        let key = EnvVars::proxy_index_proxy_for(&env_name);
        let proxy_for = required(&key)?
            .parse()
            .map_err(|err| IndexSettingsError::InvalidTarget(key, err))?;
        let key = EnvVars::proxy_index_artifact_base_url(&env_name);
        let artifact_base_url = parse_url(&key, &required(&key)?)?;

        let mut proxy = ProxyIndex::new(url.into(), proxy_for, artifact_base_url);
        proxy.name = Some(name);
        proxies.push(proxy);
    }
    Ok(Some(proxies))
}

/// Whether a bare default index may name a proxy for its upstream.
pub fn allow_proxy_default() -> Result<bool, IndexSettingsError> {
    Ok(parse_boolish_environment_variable(EnvVars::UV_ALLOW_PROXY_DEFAULT)? == Some(true))
}

/// Index declarations for pip, which can receive more indexes from requirements files.
#[derive(Clone)]
pub struct PipIndexOptions {
    locations: IndexLocations,
    /// A requirements file can change which index a proxy targets. Keep the original
    /// declarations only when a proxy can stand in for a default.
    declarations: Option<IndexOptions>,
}

impl PipIndexOptions {
    /// Resolve the configured indexes together with the lower-priority requirements file entries.
    pub fn with_requirements(
        self,
        index_url: Option<IndexUrl>,
        extra_index_urls: Vec<IndexUrl>,
        find_links: Vec<IndexUrl>,
        no_index: bool,
    ) -> Result<IndexLocations, IndexSettingsError> {
        let indexes: Vec<_> = extra_index_urls
            .into_iter()
            .map(Index::from_extra_index_url)
            .chain(index_url.map(Index::from_index_url))
            .map(|index| index.with_origin(Origin::RequirementsTxt))
            .collect();
        let flat_index = find_links
            .into_iter()
            .map(Index::from_find_links)
            .map(|index| index.with_origin(Origin::RequirementsTxt));
        if !indexes.is_empty()
            && let Some(mut options) = self.declarations
        {
            options.index.get_or_insert_default().extend(indexes);
            options
                .find_links
                .get_or_insert_default()
                .extend(flat_index.map(Into::into));
            options.no_index = Some(options.no_index.unwrap_or_default() || no_index);
            options.resolve_proxy_defaults();
            return Ok(options.try_into()?);
        }
        Ok(self
            .locations
            .combine(indexes, flat_index.collect(), no_index)?)
    }

    pub fn into_locations(self) -> IndexLocations {
        self.locations
    }
}

impl std::fmt::Debug for PipIndexOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.locations.fmt(f)
    }
}

impl EnvironmentOptions {
    /// Validate the command settings, retaining the declarations for requirements files.
    pub fn pip_indexes(
        &self,
        indexes: IndexOptions,
    ) -> Result<PipIndexOptions, IndexSettingsError> {
        let mut options = self
            .indexes
            .clone()
            .combine(indexes)
            .with_artifact_base_urls()?;
        let declarations = if allow_proxy_default()? && options.proxy_index.is_some() {
            // Requirements file indexes come after all command and configuration indexes.
            options.collect_indexes();
            let declarations = options.clone();
            options.resolve_proxy_defaults();
            Some(declarations)
        } else {
            None
        };
        Ok(PipIndexOptions {
            locations: options.try_into()?,
            declarations,
        })
    }

    /// Resolve index locations for commands that do not merge resolver options.
    pub fn resolve_index_locations(
        &self,
        indexes: IndexOptions,
    ) -> Result<IndexLocations, IndexSettingsError> {
        let indexes = self.indexes.clone().combine(indexes);
        Ok(indexes.with_resolved_indexes()?.try_into()?)
    }
}

impl ResolverInstallerOptions {
    /// Merge CLI options with the current configuration and any saved tool receipt.
    ///
    /// Apply upstream URLs to the merged options so tool receipts retain the same URLs as
    /// the resolved settings.
    pub fn combine_with_configured(self, configured: Self) -> Result<Self, IndexSettingsError> {
        let options = self.combine(configured);
        Ok(Self {
            indexes: options.indexes.with_resolved_indexes()?,
            ..options
        })
    }
}

impl IndexOptions {
    /// Apply artifact base URL overrides and resolve defaults that point at proxies.
    ///
    /// For example, `UV_DEFAULT_INDEX` can point at a mirror that `uv.toml` declares as a
    /// proxy for PyPI. With `UV_ALLOW_PROXY_DEFAULT=1`, replace the mirror with PyPI in place.
    /// Dropping the entry could let the project's default take precedence.
    fn with_resolved_indexes(self) -> Result<Self, IndexSettingsError> {
        let mut options = self.with_artifact_base_urls()?;
        if allow_proxy_default()? {
            options.resolve_proxy_defaults();
        }
        Ok(options)
    }

    /// Resolve `proxy-for` against the original declarations before replacing any defaults.
    fn resolve_proxy_defaults(&mut self) {
        let Some(proxies) = &self.proxy_index else {
            return;
        };
        let indexes = self
            .index
            .iter()
            .flatten()
            .chain(self.extra_index_url.iter().flatten().map(AsRef::as_ref))
            .chain(self.index_url.iter().map(AsRef::as_ref));
        let defaults: Vec<_> = proxies
            .iter()
            .filter_map(|proxy| {
                let upstream = proxy.proxy_for.default_index(indexes.clone())?;
                Some((&proxy.url, upstream.clone()))
            })
            .collect();
        let upstream = |index: &Index| {
            defaults
                .iter()
                .find(|(url, _)| index.is_bare_default_at(url))
                .map(|(_, upstream)| upstream)
        };
        for index in self.index.iter_mut().flatten() {
            if let Some(default) = upstream(index) {
                index.clone_from(default);
            }
        }
        if let Some(index) = self.index_url.take() {
            let mut index = Index::from(index);
            if let Some(default) = upstream(&index) {
                index.url.clone_from(default.url());
            }
            self.index_url = Some(index.into());
        }
    }

    /// Apply upstream artifact URLs after combining indexes from all configuration sources.
    fn with_artifact_base_urls(mut self) -> Result<Self, IndexSettingsError> {
        let (Some(indexes), Some(proxies)) = (&mut self.index, &self.proxy_index) else {
            return Ok(self);
        };
        if self.no_index == Some(true) {
            return Ok(self);
        }
        let mut seen = BTreeSet::new();
        let mut overrides = BTreeMap::new();
        for index in indexes {
            let Some(name) = &index.name else {
                continue;
            };
            if !seen.insert(name) {
                continue;
            }
            if !proxies.iter().any(|proxy| proxy.proxy_for.matches(index)) {
                continue;
            }
            let env_name = name.to_env_var();
            let key = EnvVars::index_artifact_base_url(&env_name);
            let Some(value) = index_env_var(&key)? else {
                continue;
            };
            if let Some(other) = overrides.insert(env_name, name) {
                return Err(IndexSettingsError::AmbiguousName(
                    other.clone(),
                    name.clone(),
                    key,
                ));
            }
            index.artifact_base_url = Some(parse_url(&key, &value)?);
        }
        Ok(self)
    }
}
