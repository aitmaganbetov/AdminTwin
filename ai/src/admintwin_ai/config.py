"""Загрузка конфигурации провайдеров и Model Profiles.

Ключи провайдеров никогда не хранятся в конфигурации: в ней только ссылки
(``api_key_ref``), которые разрешает ``SecretResolver`` (в production —
Vault клиента, §6.1 BYO; в dev — переменные окружения). Агентам ключи не
передаются никогда (§23 п.10): ими владеет только этот слой.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, Protocol

import yaml
from pydantic import BaseModel, ConfigDict, Field

from admintwin_ai.errors import ProviderConfigError
from admintwin_ai.profiles import ModelProfile, ProfileRegistry
from admintwin_ai.providers.base import ConnectionMode, LLMProvider, ProviderCapabilities
from admintwin_ai.providers.claude import CLAUDE_MODE_CAPABILITIES, ClaudeProvider
from admintwin_ai.providers.claude.subscription import ClaudeAgentSDKRunner
from admintwin_ai.providers.local import LocalProvider
from admintwin_ai.providers.openai import OPENAI_MODE_CAPABILITIES, OpenAIProvider
from admintwin_ai.providers.openai.codex import CodexCLIRunner
from admintwin_ai.providers.subscription import SubscriptionProvider


class SecretResolver(Protocol):
    def resolve(self, ref: str) -> str: ...


class EnvSecretResolver:
    """Dev-резолвер: ``env:NAME``. Ссылки ``vault:`` требуют Vault-резолвера."""

    def resolve(self, ref: str) -> str:
        scheme, _, name = ref.partition(":")
        if scheme != "env" or not name:
            raise ProviderConfigError(f"secret ref '{ref}' is not supported by EnvSecretResolver")
        value = os.environ.get(name)
        if not value:
            raise ProviderConfigError(f"secret ref '{ref}' is not set")
        return value


class ProviderConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["claude", "openai", "local"]
    mode: ConnectionMode = ConnectionMode.API_KEY
    api_key_ref: str | None = None
    base_url: str | None = None
    timeout_s: float = 120.0
    max_retries: int = 2
    # claude
    server_side_fallback: bool = False
    # mode: subscription (§6.2 b, §6.7; release gate ADR-007)
    #   claude: oauth_token_ref (`claude setup-token`) и/или config_dir (`claude /login`)
    #   openai: codex_home (`codex login`)
    oauth_token_ref: str | None = None
    config_dir: str | None = None
    codex_home: str | None = None
    cli_path: str | None = None
    # openai
    organization: str | None = None
    # local
    allowed_endpoints: list[str] = Field(default_factory=list)
    declared_capabilities: ProviderCapabilities | None = None


class AIConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    providers: dict[str, ProviderConfig]
    profiles: dict[str, dict[str, Any]]

    def model_profiles(self) -> list[ModelProfile]:
        return [ModelProfile(id=pid, **body) for pid, body in self.profiles.items()]


def load_config(path: str | Path) -> AIConfig:
    with Path(path).open(encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return AIConfig.model_validate(raw)


def build_subscription_provider(provider_id: str, cfg: ProviderConfig,
                                resolver: SecretResolver, *, enabled: bool,
                                runner: Any | None = None) -> SubscriptionProvider:
    """Подписочный канал. ``enabled=False`` (feature flag) — канал выключен, секреты
    не разрешаются, профили на нём отключаются (маршрутизатор уходит на API-ключ/Local)."""
    if cfg.kind == "local":
        raise ProviderConfigError(f"provider '{provider_id}': local has no subscription mode")
    caps = (CLAUDE_MODE_CAPABILITIES if cfg.kind == "claude"
            else OPENAI_MODE_CAPABILITIES)[ConnectionMode.SUBSCRIPTION]
    probe = None
    if enabled and runner is None:
        if cfg.kind == "claude":
            token = resolver.resolve(cfg.oauth_token_ref) if cfg.oauth_token_ref else None
            claude = ClaudeAgentSDKRunner(provider_id, oauth_token=token,
                                          config_dir=cfg.config_dir, cli_path=cfg.cli_path,
                                          timeout_s=cfg.timeout_s)
            runner, probe = claude, claude.probe
        else:
            codex = CodexCLIRunner(provider_id, codex_home=cfg.codex_home,
                                   cli_path=cfg.cli_path, timeout_s=cfg.timeout_s)
            runner, probe = codex, codex.probe
    return SubscriptionProvider(provider_id, kind=cfg.kind, capabilities=caps,
                                runner=runner if enabled else None, probe=probe)


def build_provider(provider_id: str, cfg: ProviderConfig, resolver: SecretResolver,
                   client: Any | None = None, *,
                   subscription_enabled: bool = False) -> LLMProvider:
    if cfg.mode is ConnectionMode.SUBSCRIPTION:
        return build_subscription_provider(provider_id, cfg, resolver,
                                           enabled=subscription_enabled, runner=client)
    api_key = resolver.resolve(cfg.api_key_ref) if cfg.api_key_ref and client is None else None
    if cfg.kind == "claude":
        return ClaudeProvider(provider_id, mode=cfg.mode, api_key=api_key, base_url=cfg.base_url,
                              timeout_s=cfg.timeout_s, max_retries=cfg.max_retries,
                              server_side_fallback=cfg.server_side_fallback, client=client)
    if cfg.kind == "openai":
        return OpenAIProvider(provider_id, mode=cfg.mode, api_key=api_key, base_url=cfg.base_url,
                              organization=cfg.organization, timeout_s=cfg.timeout_s,
                              max_retries=cfg.max_retries, client=client)
    if cfg.base_url is None or cfg.declared_capabilities is None:
        raise ProviderConfigError(
            f"local provider '{provider_id}' needs base_url and declared_capabilities"
        )
    return LocalProvider(provider_id, base_url=cfg.base_url,
                         allowed_endpoints=cfg.allowed_endpoints,
                         declared_capabilities=cfg.declared_capabilities, api_key=api_key,
                         timeout_s=cfg.timeout_s, max_retries=cfg.max_retries, client=client)


def build_registry(config: AIConfig, resolver: SecretResolver,
                   clients: Mapping[str, Any] | None = None, *,
                   subscription_enabled: bool = False) -> ProfileRegistry:
    """``clients`` — подмена SDK-клиентов (для подписки — раннеров) по id провайдера.

    ``subscription_enabled`` — feature flag подписочных каналов (§6.7): выключен —
    профили на подписке получают ``enabled=False`` и маршрутизатор переходит к
    следующему кандидату (API-ключ / Local) без потери функций.
    """
    clients = clients or {}
    providers = {
        pid: build_provider(pid, cfg, resolver, clients.get(pid),
                            subscription_enabled=subscription_enabled)
        for pid, cfg in config.providers.items()
    }
    profiles: list[ModelProfile] = []
    for profile in config.model_profiles():
        cfg = config.providers.get(profile.provider)
        if cfg is not None and cfg.mode is ConnectionMode.SUBSCRIPTION:
            if not profile.owner_tenant_id:
                raise ProviderConfigError(
                    f"profile '{profile.id}' uses subscription provider '{profile.provider}': "
                    "owner_tenant_id is required (customer's own account only, §6.8)")
            if not subscription_enabled:
                profile = profile.model_copy(update={"enabled": False})
        profiles.append(profile)
    return ProfileRegistry(profiles, providers)
