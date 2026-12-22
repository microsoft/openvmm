// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

use petri_artifacts_common::capabilities;
use petri_artifacts_common::tags::IsTestIso;
use petri_artifacts_common::tags::IsTestVhd;
use petri_artifacts_common::tags::MachineArch;
use proc_macro2::Ident;
use proc_macro2::Span;
use proc_macro2::TokenStream;
use quote::ToTokens;
use quote::quote;
use syn::Error;
use syn::ItemFn;
use syn::Path;
use syn::Token;
use syn::parse::Parse;
use syn::parse::ParseStream;
use syn::parse_macro_input;
use syn::spanned::Spanned;

struct Config {
    vmm: Option<Vmm>,
    firmware: Firmware,
    arch: MachineArch,
    span: Span,
    extra_deps: Vec<Path>,
    /// If unstable, the reason why.
    unstable: Option<Unstable>,
    /// If ignored, the reason why (compile-time documentation only).
    ignored: Option<String>,
}

struct ResolvedConfig {
    vmm: Vmm,
    firmware: Firmware,
    arch: MachineArch,
    extra_deps: Vec<Path>,
    unstable: Option<Unstable>,
    ignored: Option<String>,
    requires_host_cpu: Option<HostCpu>,
    requires_capabilities: Vec<&'static str>,
}

struct MaybeNestedResolvedConfig {
    l1_config: ResolvedConfig,
    nested_config: Option<NestedResolvedConfig>,
}

struct NestedResolvedConfig {
    archive_artifact: Path,
    test_module: syn::LitStr,
    inner_module: syn::LitStr,
    test_fn: Ident,
    l2_config: ResolvedConfig,
}

/// Reason automatically applied to every Hyper-V VBS config.
const HYPERV_VBS_UNSTABLE_REASON: &str = "Hyper-V VBS failures are not currently actionable.";

#[derive(Clone)]
struct Unstable {
    reason: String,
    on: Option<HostHypervisor>,
}

impl Parse for Unstable {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let on = if input.peek(syn::Ident) && input.fork().parse::<Ident>()? == "on" {
            input.parse::<Ident>()?;
            input.parse::<Token![=]>()?;
            let hypervisor = input.parse()?;
            input.parse::<Token![,]>()?;
            Some(hypervisor)
        } else {
            None
        };
        let reason = parse_reason(input)?;
        Ok(Self { reason, on })
    }
}

#[derive(Clone, Copy)]
enum HostHypervisor {
    Mshv,
    Kvm,
    Whp,
    Hvf,
}

impl Parse for HostHypervisor {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let ident = input.parse::<Ident>()?;
        match ident.to_string().as_str() {
            "mshv" => Ok(Self::Mshv),
            "kvm" => Ok(Self::Kvm),
            "whp" => Ok(Self::Whp),
            "hvf" => Ok(Self::Hvf),
            _ => Err(Error::new(
                ident.span(),
                "expected an OpenVMM backend: mshv, kvm, whp, or hvf",
            )),
        }
    }
}

impl ToTokens for HostHypervisor {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        let variant = match self {
            Self::Mshv => quote!(Mshv),
            Self::Kvm => quote!(Kvm),
            Self::Whp => quote!(Whp),
            Self::Hvf => quote!(Hvf),
        };
        tokens.extend(quote!(::petri::requirements::OpenVmmHypervisor::#variant));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Vmm {
    #[expect(clippy::enum_variant_names)]
    OpenVmm,
    HyperV,
    Qemu,
}

/// Host CPU requirement selected by a test-wide override.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HostCpu {
    Amd,
    AmdMilanOrGenoa,
    Intel,
}

enum Firmware {
    LinuxDirect(FirmwareOptions),
    LinuxDirectBzImage,
    Pcat(PcatGuest),
    Uefi(UefiGuest),
    LegacyHclUefi(IsolationType, UefiGuest),
    OpenhclLinuxDirect,
    OpenhclPcat(PcatGuest),
    OpenhclUefi(FirmwareOptions, UefiGuest),
}

impl Firmware {
    fn isolation(&self) -> Option<&IsolationType> {
        match self {
            Self::LegacyHclUefi(isolation, _) => Some(isolation),
            Self::LinuxDirect(options) | Self::OpenhclUefi(options, _) => {
                options.isolation.as_ref()
            }
            Self::LinuxDirectBzImage
            | Self::Pcat(_)
            | Self::Uefi(_)
            | Self::OpenhclLinuxDirect
            | Self::OpenhclPcat(_) => None,
        }
    }
}

#[derive(Default)]
struct FirmwareOptions {
    isolation: Option<IsolationType>,
}

enum IsolationType {
    Vbs,
    Snp,
    Tdx,
}

enum PcatGuest {
    Vhd(ImageInfo),
    Iso(ImageInfo),
}

enum UefiGuest {
    Mshv,
    Vhd(ImageInfo),
    GuestTestUefi(MachineArch),
    None,
}

struct ImageInfo {
    image_artifact: TokenStream,
    arch: MachineArch,
    name_prefix: String,
}

struct Args {
    configs: Vec<MaybeNestedConfig>,
}

struct ArgsWithOverrides {
    args: Args,
    overrides: ParsedOverrides,
}

struct ResolvedArgs {
    configs: Vec<MaybeNestedResolvedConfig>,
    with_vtl0_pipette: bool,
}

fn arch_to_str(arch: MachineArch) -> &'static str {
    match arch {
        MachineArch::X86_64 => "x64",
        MachineArch::Aarch64 => "aarch64",
    }
}

fn arch_to_tokens(arch: MachineArch) -> TokenStream {
    match arch {
        MachineArch::X86_64 => quote!(::petri_artifacts_common::tags::MachineArch::X86_64),
        MachineArch::Aarch64 => quote!(::petri_artifacts_common::tags::MachineArch::Aarch64),
    }
}

impl ResolvedConfig {
    fn name_prefix(&self) -> String {
        let arch_prefix = arch_to_str(self.arch);

        let vmm_prefix = match self.vmm {
            Vmm::OpenVmm => "openvmm",
            Vmm::HyperV => "hyperv",
            Vmm::Qemu => "qemu",
        };

        let firmware_prefix = match &self.firmware {
            Firmware::LinuxDirect(_) => "linux",
            Firmware::LinuxDirectBzImage => "linux_bzimage",
            Firmware::Pcat(_) => "pcat",
            Firmware::Uefi(_) => "uefi",
            Firmware::LegacyHclUefi(..) => "legacy_hcl_uefi",
            Firmware::OpenhclLinuxDirect => "openhcl_linux",
            Firmware::OpenhclPcat(..) => "openhcl_pcat",
            Firmware::OpenhclUefi(..) => "openhcl_uefi",
        };

        let guest_prefix = match &self.firmware {
            Firmware::LinuxDirect(_)
            | Firmware::LinuxDirectBzImage
            | Firmware::OpenhclLinuxDirect => None,
            Firmware::Pcat(guest) | Firmware::OpenhclPcat(guest) => Some(guest.name_prefix()),
            Firmware::Uefi(guest)
            | Firmware::LegacyHclUefi(_, guest)
            | Firmware::OpenhclUefi(_, guest) => guest.name_prefix(),
        };

        let mut name_prefix = format!("{}_{}_{}", vmm_prefix, firmware_prefix, arch_prefix);
        if let Some(guest_prefix) = guest_prefix {
            name_prefix.push('_');
            name_prefix.push_str(&guest_prefix);
        }
        if let Some(isolation) = self.firmware.isolation() {
            name_prefix.push('_');
            name_prefix.push_str(isolation.name());
        }

        name_prefix
    }
}

impl PcatGuest {
    fn name_prefix(&self) -> String {
        match self {
            PcatGuest::Vhd(vhd) => vhd.name_prefix.clone(),
            PcatGuest::Iso(iso) => iso.name_prefix.clone(),
        }
    }
}

impl ToTokens for PcatGuest {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        tokens.extend(match self {
            PcatGuest::Vhd(known_vhd) => {
                let vhd = known_vhd.image_artifact.clone();
                quote!(::petri::PcatGuest::Vhd(petri::BootImageConfig::from_vhd(resolver.require_source(#vhd, ::petri::RemoteAccess::Allow))))
            }
            PcatGuest::Iso(known_iso) => {
                let iso = known_iso.image_artifact.clone();
                quote!(::petri::PcatGuest::Iso(petri::BootImageConfig::from_iso(resolver.require_source(#iso, ::petri::RemoteAccess::Allow))))
            }
        });
    }
}

impl UefiGuest {
    fn name_prefix(&self) -> Option<String> {
        match self {
            UefiGuest::Vhd(known_vhd) => Some(known_vhd.name_prefix.clone()),
            UefiGuest::GuestTestUefi(arch) => Some(format!("guest_test_{}", arch_to_str(*arch))),
            UefiGuest::None => None,
            UefiGuest::Mshv => Some("mshv".into()),
        }
    }
}

impl ToTokens for UefiGuest {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        tokens.extend(match self {
            UefiGuest::Vhd(known_vhd) => {
                let v = known_vhd.image_artifact.clone();
                quote!(::petri::UefiGuest::Vhd(petri::BootImageConfig::from_vhd(resolver.require_source(#v, ::petri::RemoteAccess::Allow))))
            }
            UefiGuest::GuestTestUefi(arch) => {
                let arch_tokens = arch_to_tokens(*arch);
                quote!(::petri::UefiGuest::guest_test_uefi(resolver, #arch_tokens))
            }
            UefiGuest::None => quote!(::petri::UefiGuest::None),
            UefiGuest::Mshv => quote!(::petri::UefiGuest::Mshv(::petri::mshv_boot::MshvBoot::resolve(resolver))),
        });
    }
}

struct FirmwareAndArch {
    firmware: Firmware,
    arch: MachineArch,
}

impl ToTokens for FirmwareAndArch {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        let arch = arch_to_tokens(self.arch);
        tokens.extend(match &self.firmware {
            Firmware::LinuxDirect(FirmwareOptions { isolation }) => {
                let isolation = match isolation {
                    Some(i) => quote!(Some(#i)),
                    None => quote!(None),
                };
                quote!(::petri::Firmware::linux_direct(resolver, #arch, #isolation))
            }
            Firmware::LinuxDirectBzImage => {
                quote!(::petri::Firmware::linux_direct_bzimage(resolver))
            }
            Firmware::Pcat(guest) => {
                quote!(::petri::Firmware::pcat(resolver, #guest))
            }
            Firmware::Uefi(guest) => {
                quote!(::petri::Firmware::uefi(resolver, #arch, #guest))
            }
            Firmware::LegacyHclUefi(isolation, guest) => {
                quote!(::petri::Firmware::legacy_hcl_uefi(#guest, #isolation))
            }
            Firmware::OpenhclLinuxDirect => {
                quote!(::petri::Firmware::openhcl_linux_direct(resolver, #arch))
            }
            Firmware::OpenhclPcat(guest) => {
                quote!(::petri::Firmware::openhcl_pcat(resolver, #guest))
            }
            Firmware::OpenhclUefi(FirmwareOptions { isolation }, guest) => {
                let isolation = match isolation {
                    Some(i) => quote!(Some(#i)),
                    None => quote!(None),
                };
                quote!(::petri::Firmware::openhcl_uefi(resolver, #arch, #guest, #isolation))
            }
        })
    }
}

impl Parse for ArgsWithOverrides {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        // Syntax: a comma-separated list of attributes followed by a single
        // `configs(...)` group of firmware entries, e.g.
        //   #[vmm_test_with(openvmm, amd, configs(linux_direct_x64, ...))]
        //   #[vmm_test_with(requires(vpci), configs(...))]
        //
        // By convention the vmm (if specified) comes first and `configs(...)`
        // comes last; both are enforced below. Floating the attributes as
        // plain idents (rather than wrapping them in a tuple) keeps the whole
        // attribute a valid meta item, which is what lets rustfmt format it.
        let mut overrides = ParsedOverrides::new();
        let mut args = None;
        let mut position = 0usize;

        while !input.is_empty() {
            let ident = input.parse::<Ident>()?;
            let ident_string = ident.to_string();
            match ident_string.as_str() {
                "configs" => {
                    let configs;
                    syn::parenthesized!(configs in input);
                    args = Some(configs.parse::<Args>()?);
                    // Tolerate an optional trailing comma after `configs(...)`.
                    if input.peek(Token![,]) {
                        input.parse::<Token![,]>()?;
                    }
                    if !input.is_empty() {
                        return Err(input.error("`configs(...)` must be the last argument"));
                    }
                    break;
                }
                "requires" => {
                    let capabilities;
                    syn::parenthesized!(capabilities in input);
                    for capability in parse_required_capabilities(&capabilities)? {
                        overrides.add_capability(capability.span, capability.name)?;
                    }
                }
                "openvmm" | "hyperv" | "qemu" => {
                    if position != 0 {
                        return Err(Error::new(
                            ident.span(),
                            "the vmm must be the first argument",
                        ));
                    }
                    overrides.vmm = match ident_string.as_str() {
                        "openvmm" => Some(Vmm::OpenVmm),
                        "hyperv" => Some(Vmm::HyperV),
                        "qemu" => Some(Vmm::Qemu),
                        _ => unreachable!(),
                    };
                }
                "unstable" => {
                    let inner;
                    syn::parenthesized!(inner in input);
                    let unstable = inner.parse::<Unstable>()?;
                    let _: Option<Token![,]> = inner.parse()?;
                    if !inner.is_empty() {
                        return Err(inner.error(
                            "expected `unstable(reason = \"...\")` or \
                             `unstable(on = <backend>, reason = \"...\")`",
                        ));
                    }
                    if overrides.unstable.replace(unstable).is_some() {
                        return Err(Error::new(ident.span(), "conflicting override"));
                    }
                }
                "ignore" => {
                    let inner;
                    syn::parenthesized!(inner in input);
                    let reason = parse_reason(&inner)?;
                    // Tolerate a trailing comma (e.g. from rustfmt).
                    let _: Option<Token![,]> = inner.parse()?;
                    if !inner.is_empty() {
                        return Err(inner.error(
                            "whole-list `ignore` takes only `reason = \"...\"`; \
                             wrap an individual config to scope it",
                        ));
                    }
                    if overrides.ignored.replace(reason).is_some() {
                        return Err(Error::new(ident.span(), "conflicting override"));
                    }
                }
                _ => overrides.apply_ident(&ident)?,
            }

            position += 1;
            if input.is_empty() {
                break;
            }
            input.parse::<Token![,]>()?;
        }

        let args =
            args.ok_or_else(|| input.error("expected a `configs(...)` group of firmware entries"))?;

        Ok(overrides.finish(args))
    }
}

struct ParsedOverrides {
    vmm: Option<Vmm>,
    unstable: Option<Unstable>,
    ignored: Option<String>,
    with_vtl0_pipette: bool,
    requires_host_cpu: Option<HostCpu>,
    requires_capabilities: Vec<&'static str>,
}

impl ParsedOverrides {
    fn new() -> Self {
        Self {
            vmm: None,
            unstable: None,
            ignored: None,
            with_vtl0_pipette: true,
            requires_host_cpu: None,
            requires_capabilities: Vec::new(),
        }
    }

    fn apply_ident(&mut self, ident: &Ident) -> syn::Result<()> {
        let conflict_err = || Err(Error::new(ident.span(), "conflicting override"));
        let cpu = match ident.to_string().as_str() {
            "noagent" => {
                if !self.with_vtl0_pipette {
                    return conflict_err();
                }
                self.with_vtl0_pipette = false;
                return Ok(());
            }
            "amd" => HostCpu::Amd,
            "amd_milan_or_genoa" => HostCpu::AmdMilanOrGenoa,
            "intel" => HostCpu::Intel,
            _ => return Err(Error::new(ident.span(), "unrecognized vmm test override")),
        };
        if self.requires_host_cpu.replace(cpu).is_some() {
            return conflict_err();
        }
        Ok(())
    }

    fn add_capability(&mut self, span: Span, capability: &'static str) -> syn::Result<()> {
        if self.requires_capabilities.contains(&capability) {
            return Err(Error::new(span, "duplicate required capability"));
        }
        self.requires_capabilities.push(capability);
        Ok(())
    }

    fn finish(self, args: Args) -> ArgsWithOverrides {
        ArgsWithOverrides {
            args,
            overrides: self,
        }
    }
}

struct RequiredCapability {
    span: Span,
    name: &'static str,
}

fn parse_required_capabilities(input: ParseStream<'_>) -> syn::Result<Vec<RequiredCapability>> {
    let idents = input.parse_terminated(Ident::parse, Token![,])?;
    if idents.is_empty() {
        return Err(input.error("requires expects at least one capability"));
    }

    idents
        .into_iter()
        .map(|ident| {
            let name = ident.to_string();
            let name = capabilities::known(&name).ok_or_else(|| {
                Error::new(ident.span(), format!("unknown test capability `{name}`"))
            })?;
            Ok(RequiredCapability {
                span: ident.span(),
                name,
            })
        })
        .collect()
}

impl Config {
    fn resolve(self, overrides: &ParsedOverrides) -> syn::Result<ResolvedConfig> {
        let mut config = ResolvedConfig {
            vmm: match (overrides.vmm, self.vmm) {
                (Some(Vmm::HyperV), Some(Vmm::HyperV))
                | (Some(Vmm::HyperV), None)
                | (None, Some(Vmm::HyperV)) => Vmm::HyperV,
                (Some(Vmm::OpenVmm), Some(Vmm::OpenVmm))
                | (Some(Vmm::OpenVmm), None)
                | (None, Some(Vmm::OpenVmm)) => Vmm::OpenVmm,
                (Some(Vmm::Qemu), Some(Vmm::Qemu))
                | (Some(Vmm::Qemu), None)
                | (None, Some(Vmm::Qemu)) => Vmm::Qemu,
                (None, None) => {
                    return Err(Error::new(self.span, "vmm must be specified"));
                }
                _ => return Err(Error::new(self.span, "vmm mismatch")),
            },
            firmware: self.firmware,
            arch: self.arch,
            extra_deps: self.extra_deps,
            // A per-config unstable marker replaces the whole-list reason and condition.
            // A config may carry both `unstable` and `ignored`; `ignore`
            // dominates at runtime (the test is skipped).
            unstable: self.unstable.or_else(|| overrides.unstable.clone()),
            ignored: self.ignored.or_else(|| overrides.ignored.clone()),
            requires_host_cpu: overrides.requires_host_cpu,
            requires_capabilities: overrides.requires_capabilities.clone(),
        };
        if config.vmm != Vmm::OpenVmm
            && config
                .unstable
                .as_ref()
                .is_some_and(|unstable| unstable.on.is_some())
        {
            return Err(Error::new(
                self.span,
                "`unstable(on = ...)` requires OpenVMM configurations",
            ));
        }
        if config.vmm == Vmm::HyperV
            && matches!(
                &config.firmware,
                Firmware::OpenhclUefi(
                    FirmwareOptions {
                        isolation: Some(IsolationType::Vbs),
                    },
                    _
                )
            )
        {
            config.unstable.get_or_insert_with(|| Unstable {
                reason: HYPERV_VBS_UNSTABLE_REASON.to_string(),
                on: None,
            });
        }
        if matches!(&config.firmware, Firmware::LegacyHclUefi(..)) && config.vmm != Vmm::HyperV {
            return Err(Error::new(self.span, "legacy HCL requires Hyper-V"));
        }
        if matches!(&config.firmware, Firmware::Uefi(UefiGuest::Mshv)) {
            if config.vmm != Vmm::OpenVmm {
                return Err(Error::new(self.span, "mshv requires the OpenVMM backend"));
            }
            if !config
                .requires_capabilities
                .contains(&capabilities::NESTED_MSHV)
            {
                config.requires_capabilities.push(capabilities::NESTED_MSHV);
            }
        }
        Ok(config)
    }
}

impl NestedConfig {
    fn resolve(self, overrides: &ParsedOverrides) -> syn::Result<NestedResolvedConfig> {
        Ok(NestedResolvedConfig {
            archive_artifact: self.archive_artifact,
            test_module: self.test_module,
            inner_module: self.inner_module,
            test_fn: self.test_fn,
            l2_config: self.l2_config.resolve(overrides)?,
        })
    }
}

impl MaybeNestedConfig {
    fn resolve(self, overrides: &ParsedOverrides) -> syn::Result<MaybeNestedResolvedConfig> {
        let mut default_overrides = ParsedOverrides::new();
        let (l1_overrides, l2_overrides) = if let Some(nested_config) = &self.nested_config {
            default_overrides.add_capability(self.l1_config.span, "nested_virt")?;
            for capability in &nested_config.l1_requires {
                default_overrides.add_capability(capability.span, capability.name)?;
            }
            (&default_overrides, overrides)
        } else {
            (overrides, &default_overrides)
        };
        Ok(MaybeNestedResolvedConfig {
            l1_config: self.l1_config.resolve(l1_overrides)?,
            nested_config: self
                .nested_config
                .map(|c| c.resolve(l2_overrides))
                .transpose()?,
        })
    }
}

impl ArgsWithOverrides {
    fn resolve(self) -> syn::Result<ResolvedArgs> {
        let ArgsWithOverrides {
            args: Args { configs },
            overrides,
        } = self;

        let mut resolved_configs = Vec::new();

        for config in configs.into_iter() {
            resolved_configs.push(config.resolve(&overrides)?);
        }

        Ok(ResolvedArgs {
            configs: resolved_configs,
            with_vtl0_pipette: overrides.with_vtl0_pipette,
        })
    }
}

impl Parse for Args {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(input.error("expected at least one firmware entry"));
        }

        let configs: Vec<_> = input
            .parse_terminated(MaybeNestedConfig::parse, Token![,])?
            .into_iter()
            .collect();

        if configs.is_empty() {
            return Err(input.error("expected at least one firmware entry"));
        }

        for config in &configs {
            validate_firmware(&config.l1_config)?;
            if let Some(nested_config) = config.nested_config.as_ref() {
                validate_firmware(&nested_config.l2_config)?;
            }
        }

        Ok(Args { configs })
    }
}

fn validate_firmware(config: &Config) -> syn::Result<()> {
    match config.firmware {
        Firmware::Uefi(UefiGuest::Mshv) => {
            if config.arch != MachineArch::X86_64
                || config.vmm.is_some_and(|vmm| vmm != Vmm::OpenVmm)
            {
                return Err(Error::new(config.span, "mshv requires x86-64 OpenVMM UEFI"));
            }
        }
        Firmware::OpenhclUefi(_, UefiGuest::Mshv) => {
            return Err(Error::new(config.span, "mshv does not support OpenHCL"));
        }
        Firmware::LegacyHclUefi(_, UefiGuest::Mshv) => {
            return Err(Error::new(config.span, "mshv does not support legacy HCL"));
        }
        Firmware::Uefi(UefiGuest::Vhd(ImageInfo { arch, .. }))
        | Firmware::LegacyHclUefi(_, UefiGuest::Vhd(ImageInfo { arch, .. })) => {
            if config.arch != arch {
                return Err(Error::new(
                    config.span,
                    "firmware architecture must match guest architecture",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

impl Parse for MaybeNestedConfig {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let word = input.parse::<Ident>()?;
        let word_string = word.to_string();

        if word_string == "nested" {
            let inner;
            syn::parenthesized!(inner in input);
            parse_nested(&inner)
        } else {
            Ok(parse_config(input, word)?.into())
        }
    }
}

impl Parse for Config {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let word = input.parse::<Ident>()?;
        parse_config(input, word)
    }
}

fn parse_config(input: ParseStream<'_>, word: Ident) -> syn::Result<Config> {
    let word_string = word.to_string();

    // Per-config `ignore(reason = "...", <config>)` /
    // `unstable(reason = "...", <config>)` wrappers.
    if word_string == "ignore" || word_string == "unstable" {
        let inner;
        syn::parenthesized!(inner in input);
        if word_string == "unstable"
            && inner.peek(syn::Ident)
            && inner.fork().parse::<Ident>()? == "on"
        {
            return Err(
                inner.error("use test-wide `unstable(on = ..., reason = ...)` in `vmm_test_with`")
            );
        }
        let unstable = if word_string == "unstable" {
            Some(Unstable {
                reason: parse_reason(&inner)?,
                on: None,
            })
        } else {
            None
        };
        let ignored = if word_string == "ignore" {
            Some(parse_reason(&inner)?)
        } else {
            None
        };
        inner.parse::<Token![,]>().map_err(|_| {
            Error::new(
                word.span(),
                "per-config `ignore`/`unstable` requires a config, e.g. \
                     `ignore(reason = \"...\", linux_direct_x64)`",
            )
        })?;
        let mut config = inner.parse::<Config>()?;
        // Tolerate a trailing comma (e.g. from rustfmt).
        let _: Option<Token![,]> = inner.parse()?;
        if !inner.is_empty() {
            return Err(inner.error("expected a single config after the reason"));
        }
        if config.unstable.is_some() || config.ignored.is_some() {
            return Err(Error::new(
                word.span(),
                "cannot nest `ignore`/`unstable` wrappers",
            ));
        }
        config.ignored = ignored;
        config.unstable = unstable;
        return Ok(config);
    }

    let (vmm, remainder) = if let Some(remainder) = word_string.strip_prefix("hyperv_") {
        (Some(Vmm::HyperV), remainder)
    } else if let Some(remainder) = word_string.strip_prefix("openvmm_") {
        (Some(Vmm::OpenVmm), remainder)
    } else if let Some(remainder) = word_string.strip_prefix("qemu_") {
        (Some(Vmm::Qemu), remainder)
    } else {
        (None, word_string.as_str())
    };

    let (arch, firmware) = match remainder {
        "linux_direct_x64" => (
            MachineArch::X86_64,
            Firmware::LinuxDirect(parse_linux_direct_options(input, MachineArch::X86_64)?),
        ),
        "linux_direct_bzimage_x64" => (MachineArch::X86_64, Firmware::LinuxDirectBzImage),
        "linux_direct_aarch64" => (
            MachineArch::Aarch64,
            Firmware::LinuxDirect(parse_linux_direct_options(input, MachineArch::Aarch64)?),
        ),
        "openhcl_linux_direct_x64" => (MachineArch::X86_64, Firmware::OpenhclLinuxDirect),
        "pcat_x64" => (
            MachineArch::X86_64,
            Firmware::Pcat(parse_pcat_guest(input)?),
        ),
        "uefi_x64" => (
            MachineArch::X86_64,
            Firmware::Uefi(parse_uefi_guest(input)?),
        ),
        "legacy_hcl_uefi_x64" => (
            MachineArch::X86_64,
            Firmware::LegacyHclUefi(
                parse_hcl_uefi_options(input)?.isolation.ok_or_else(|| {
                    Error::new(
                        word.span(),
                        "specify the guest isolation type for legacy HCL",
                    )
                })?,
                parse_uefi_guest(input)?,
            ),
        ),
        "uefi_aarch64" => (
            MachineArch::Aarch64,
            Firmware::Uefi(parse_uefi_guest(input)?),
        ),
        "openhcl_pcat_x64" => (
            MachineArch::X86_64,
            Firmware::OpenhclPcat(parse_pcat_guest(input)?),
        ),
        "openhcl_uefi_x64" => (
            MachineArch::X86_64,
            Firmware::OpenhclUefi(parse_hcl_uefi_options(input)?, parse_uefi_guest(input)?),
        ),
        "openhcl_uefi_aarch64" => (
            MachineArch::Aarch64,
            Firmware::OpenhclUefi(parse_hcl_uefi_options(input)?, parse_uefi_guest(input)?),
        ),
        "openhcl_linux_direct_aarch64" | "pcat_aarch64" => {
            return Err(Error::new(
                word.span(),
                "aarch64 is not supported for this firmware, use x64 instead",
            ));
        }
        _ => return Err(Error::new(word.span(), "unrecognized firmware")),
    };

    let extra_deps = parse_extra_deps(input)?;

    Ok(Config {
        vmm,
        firmware,
        arch,
        span: input.span(),
        extra_deps,
        unstable: None,
        ignored: None,
    })
}

fn parse_pcat_guest(input: ParseStream<'_>) -> syn::Result<PcatGuest> {
    let parens;
    syn::parenthesized!(parens in input);
    parens.parse::<PcatGuest>()
}

fn parse_uefi_guest(input: ParseStream<'_>) -> syn::Result<UefiGuest> {
    let parens;
    syn::parenthesized!(parens in input);
    parens.parse::<UefiGuest>()
}

impl Parse for PcatGuest {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let word = input.parse::<Ident>()?;
        match &*word.to_string() {
            "vhd" => {
                let parens;
                syn::parenthesized!(parens in input);
                let vhd = parse_vhd(&parens, Generation::Gen1)?;
                Ok(PcatGuest::Vhd(vhd))
            }
            "iso" => {
                let parens;
                syn::parenthesized!(parens in input);
                let iso = parse_iso(&parens)?;
                Ok(PcatGuest::Iso(iso))
            }
            _ => Err(Error::new(word.span(), "unrecognized pcat guest")),
        }
    }
}

impl Parse for UefiGuest {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let word = input.parse::<Ident>()?;
        match &*word.to_string() {
            "guest_test_uefi_x64" => Ok(UefiGuest::GuestTestUefi(MachineArch::X86_64)),
            "guest_test_uefi_aarch64" => Ok(UefiGuest::GuestTestUefi(MachineArch::Aarch64)),
            "none" => Ok(UefiGuest::None),
            "mshv" => Ok(UefiGuest::Mshv),
            "vhd" => {
                let parens;
                syn::parenthesized!(parens in input);
                let vhd = parse_vhd(&parens, Generation::Gen2)?;
                Ok(UefiGuest::Vhd(vhd))
            }
            _ => Err(Error::new(word.span(), "unrecognized uefi guest")),
        }
    }
}

enum Generation {
    Gen1,
    Gen2,
}

fn parse_vhd(input: ParseStream<'_>, generation: Generation) -> syn::Result<ImageInfo> {
    let word = input.parse::<Ident>()?;

    macro_rules! image_info {
        ($artifact:ty) => {
            ImageInfo {
                image_artifact: quote!($artifact),
                arch: <$artifact>::ARCH,
                name_prefix: word.to_string(),
            }
        };
    }

    match &*word.to_string() {
        "freebsd_13_2_x64" => match generation {
            Generation::Gen1 => Ok(image_info!(
                ::petri_artifacts_vmm_test::artifacts::test_vhd::FREE_BSD_13_2_X64
            )),
            Generation::Gen2 => Err(Error::new(
                word.span(),
                "FreeBSD 13.2 is not available for UEFI",
            )),
        },
        "windows_datacenter_core_2022_x64" => match generation {
            Generation::Gen1 => Ok(image_info!(
                ::petri_artifacts_vmm_test::artifacts::test_vhd::GEN1_WINDOWS_DATA_CENTER_CORE2022_X64
            )),
            Generation::Gen2 => Ok(image_info!(
                ::petri_artifacts_vmm_test::artifacts::test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2022_X64
            )),
        },
        "windows_datacenter_core_2025_x64" => match generation {
            Generation::Gen1 => Err(Error::new(
                word.span(),
                "Windows Server 2025 is not available for PCAT",
            )),
            Generation::Gen2 => Ok(image_info!(
                ::petri_artifacts_vmm_test::artifacts::test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2025_X64
            )),
        },
        "windows_datacenter_core_2025_x64_prepped" => match generation {
            Generation::Gen1 => Err(Error::new(
                word.span(),
                "Windows Server 2025 is not available for PCAT",
            )),
            Generation::Gen2 => Ok(image_info!(
                ::petri_artifacts_vmm_test::artifacts::test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2025_X64_PREPPED
            )),
        },
        "windows_datacenter_core_2022_x64_no_vmbus_prepped" => match generation {
            Generation::Gen1 => Err(Error::new(
                word.span(),
                "Windows Server 2022 no-vmbus prepped is not available for PCAT",
            )),
            Generation::Gen2 => Ok(image_info!(
                ::petri_artifacts_vmm_test::artifacts::test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2022_X64_NO_VMBUS_PREPPED
            )),
        },
        "ubuntu_2404_server_x64" => Ok(image_info!(
            ::petri_artifacts_vmm_test::artifacts::test_vhd::UBUNTU_2404_SERVER_X64
        )),
        "ubuntu_2504_server_x64" => Ok(image_info!(
            ::petri_artifacts_vmm_test::artifacts::test_vhd::UBUNTU_2504_SERVER_X64
        )),
        "alpine_3_23_x64" => Ok(image_info!(
            ::petri_artifacts_vmm_test::artifacts::test_vhd::ALPINE_3_23_X64
        )),
        "alpine_3_23_aarch64" => Ok(image_info!(
            ::petri_artifacts_vmm_test::artifacts::test_vhd::ALPINE_3_23_AARCH64
        )),
        "ubuntu_2404_server_aarch64" => Ok(image_info!(
            ::petri_artifacts_vmm_test::artifacts::test_vhd::UBUNTU_2404_SERVER_AARCH64
        )),
        "windows_11_enterprise_aarch64" => Ok(image_info!(
            ::petri_artifacts_vmm_test::artifacts::test_vhd::WINDOWS_11_ENTERPRISE_AARCH64
        )),
        _ => Err(Error::new(word.span(), "unrecognized vhd")),
    }
}

fn parse_iso(input: ParseStream<'_>) -> syn::Result<ImageInfo> {
    let word = input.parse::<Ident>()?;

    macro_rules! image_info {
        ($artifact:ty) => {
            ImageInfo {
                image_artifact: quote!($artifact),
                arch: <$artifact>::ARCH,
                name_prefix: word.to_string() + "_iso",
            }
        };
    }

    Ok(match &*word.to_string() {
        "freebsd_13_2_x64" => {
            image_info!(::petri_artifacts_vmm_test::artifacts::test_iso::FREE_BSD_13_2_X64)
        }
        _ => return Err(Error::new(word.span(), "unrecognized iso")),
    })
}

impl IsolationType {
    fn name(&self) -> &'static str {
        match self {
            Self::Vbs => "vbs",
            Self::Snp => "snp",
            Self::Tdx => "tdx",
        }
    }

    fn variant(&self) -> TokenStream {
        match self {
            Self::Vbs => quote!(Vbs),
            Self::Snp => quote!(Snp),
            Self::Tdx => quote!(Tdx),
        }
    }
}

impl Parse for FirmwareOptions {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut options = Self::default();

        let words = input.parse_terminated(|stream| stream.parse::<Ident>(), Token![,])?;
        for word in words {
            match &*word.to_string() {
                "vbs" => {
                    if options.isolation.is_some() {
                        return Err(Error::new(word.span(), "isolation type already specified"));
                    }
                    options.isolation = Some(IsolationType::Vbs);
                }
                "snp" => {
                    if options.isolation.is_some() {
                        return Err(Error::new(word.span(), "isolation type already specified"));
                    }
                    options.isolation = Some(IsolationType::Snp);
                }
                "tdx" => {
                    if options.isolation.is_some() {
                        return Err(Error::new(word.span(), "isolation type already specified"));
                    }
                    options.isolation = Some(IsolationType::Tdx);
                }
                _ => return Err(Error::new(word.span(), "unrecognized firmware option")),
            }
        }
        Ok(options)
    }
}

impl ToTokens for IsolationType {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        let variant = self.variant();
        tokens.extend(quote!(::petri::IsolationType::#variant));
    }
}

fn parse_hcl_uefi_options(input: ParseStream<'_>) -> syn::Result<FirmwareOptions> {
    if input.peek(syn::token::Paren) {
        return Ok(Default::default());
    }

    let brackets;
    syn::bracketed!(brackets in input);
    brackets.parse()
}

/// Parses optional `[isolation]` options for Linux direct.
///
/// A bracket after Linux direct can also hold extra artifact dependencies, so
/// it holds options only when every entry is a known option word.
fn parse_linux_direct_options(
    input: ParseStream<'_>,
    arch: MachineArch,
) -> syn::Result<FirmwareOptions> {
    if !bracket_holds_options(&input.fork()).unwrap_or(false) {
        return Ok(Default::default());
    }

    let span = input.span();
    let brackets;
    syn::bracketed!(brackets in input);
    let options: FirmwareOptions = brackets.parse()?;
    match (arch, &options.isolation) {
        (_, None) | (MachineArch::X86_64, Some(IsolationType::Snp)) => Ok(options),
        _ => Err(Error::new(
            span,
            "Linux direct supports only SNP isolation, and only on x64",
        )),
    }
}

fn bracket_holds_options(input: ParseStream<'_>) -> syn::Result<bool> {
    let brackets;
    syn::bracketed!(brackets in input);
    let words = brackets.parse_terminated(Path::parse, Token![,])?;
    Ok(!words.is_empty()
        && words.iter().all(|p| {
            p.get_ident()
                .is_some_and(|i| matches!(&*i.to_string(), "vbs" | "snp" | "tdx"))
        }))
}

fn parse_extra_deps(input: ParseStream<'_>) -> syn::Result<Vec<Path>> {
    if input.is_empty() || input.peek(Token![,]) {
        return Ok(vec![]);
    }

    let brackets;
    syn::bracketed!(brackets in input);
    let deps = brackets.parse_terminated(Path::parse, Token![,])?;
    Ok(deps.into_iter().collect())
}

/// Parses a mandatory `reason = "..."` argument, returning the reason string.
fn parse_reason(input: ParseStream<'_>) -> syn::Result<String> {
    let ident = input.parse::<Ident>()?;
    if ident != "reason" {
        return Err(Error::new(ident.span(), "expected `reason = \"...\"`"));
    }
    input.parse::<Token![=]>()?;
    let reason = input.parse::<syn::LitStr>()?;
    Ok(reason.value())
}

struct MaybeNestedConfig {
    l1_config: Config,
    nested_config: Option<NestedConfig>,
}

impl From<Config> for MaybeNestedConfig {
    fn from(value: Config) -> Self {
        Self {
            l1_config: value,
            nested_config: None,
        }
    }
}

struct NestedConfig {
    archive_artifact: Path,
    test_module: syn::LitStr,
    inner_module: syn::LitStr,
    test_fn: Ident,
    l1_requires: Vec<RequiredCapability>,
    l2_config: Config,
}

/// Parses a nested config
fn parse_nested(input: ParseStream<'_>) -> syn::Result<MaybeNestedConfig> {
    let parens;
    syn::parenthesized!(parens in input);
    let test_fn = parens.parse::<Ident>()?;
    parens.parse::<Token![,]>()?;
    let l1_config = parens.parse::<Config>()?;
    if l1_config.ignored.is_some() || l1_config.unstable.is_some() {
        return Err(Error::new(
            l1_config.span,
            "ignored/unstable should be applied to the l2 config",
        ));
    }
    let _: Option<Token![,]> = parens.parse()?;
    let l1_requires = if parens.is_empty() {
        Vec::new()
    } else {
        let requires = parens.parse::<Ident>()?;
        if requires != "requires" {
            return Err(Error::new(requires.span(), "expected `requires(...)`"));
        }
        let capabilities;
        syn::parenthesized!(capabilities in parens);
        let capabilities = parse_required_capabilities(&capabilities)?;
        let _: Option<Token![,]> = parens.parse()?;
        capabilities
    };
    if !parens.is_empty() {
        return Err(parens.error("unexpected tokens after the L1 config"));
    }
    input.parse::<Token![,]>()?;

    let parens;
    syn::parenthesized!(parens in input);
    let archive_artifact = parens.parse::<Path>()?;
    parens.parse::<Token![,]>()?;
    let test_module = parens.parse::<syn::LitStr>()?;
    parens.parse::<Token![,]>()?;
    let inner_module = parens.parse::<syn::LitStr>()?;
    parens.parse::<Token![,]>()?;
    let l2_config = parens.parse::<Config>()?;
    let _: Option<Token![,]> = parens.parse()?;
    if !parens.is_empty() {
        return Err(parens.error("unexpected tokens after the L2 config"));
    }
    let _: Option<Token![,]> = input.parse()?;
    if !input.is_empty() {
        return Err(parens.error("unexpected tokens after nested config"));
    }

    Ok(MaybeNestedConfig {
        l1_config,
        nested_config: Some(NestedConfig {
            archive_artifact,
            test_module,
            inner_module,
            test_fn,
            l1_requires,
            l2_config,
        }),
    })
}

/// Transform the function into VMM tests, one for each specified firmware configuration.
///
/// An individual config can be marked unstable (runs, but failures don't block
/// PRs) or ignored (skipped by default, like a libtest `#[ignore]` test) by
/// wrapping it in `unstable(reason = "...", <config>)` or
/// `ignore(reason = "...", <config>)`. The `reason` is mandatory. Use
/// `vmm_test_with` to apply either to the whole list of configs.
///
/// Use the test-wide `unstable(on = <backend>, reason = "...")` attribute in
/// `vmm_test_with` to limit instability to an OpenVMM backend.
///
/// Valid configuration options are:
/// - `{vmm}_linux_direct_{arch}[list,of,options]`: Our provided Linux direct image
/// - `{vmm}_linux_direct_bzimage_x64`: Our provided Linux direct bzImage (compressed kernel, x86_64 only)
/// - `{vmm}_openhcl_linux_direct_{arch}`: Our provided Linux direct image with OpenHCL
/// - `{vmm}_pcat_{arch}(<PCAT guest>)`: A Gen 1 configuration
/// - `{vmm}_uefi_{arch}(<UEFI guest>)`: A Gen 2 configuration
/// - `hyperv_legacy_hcl_uefi_x64[isolation](<UEFI guest>)`: A Gen 2 configuration with legacy HCL
/// - `{vmm}_openhcl_pcat_{arch}(<PCAT guest>)`: A Gen 1 configuration with OpenHCL
/// - `{vmm}_openhcl_uefi_{arch}[list,of,options](<UEFI guest>)`: A Gen 2 configuration with OpenHCL
///
/// Valid VMMs are:
/// - openvmm
/// - hyperv
/// - qemu
///
/// Valid architectures are:
/// - x64
/// - aarch64
///
/// Valid PCAT guest options are:
/// - `vhd(<VHD>)`: One of our supported VHDs
/// - `iso(<ISO>)`: One of our supported ISOs
///
/// Valid UEFI guest options are:
/// - `vhd(<VHD>)`: One of our supported VHDs
/// - `guest_test_uefi_{arch}`: Our UEFI test application
/// - `mshv`: An x86-64 mshv root on OpenVMM with shared test provisioning.
///   Requires the `nested_mshv` capability, so it is skipped on MSHV hosts.
/// - `none`: No guest
///
/// Valid x64 VHD options are:
/// - `alpine_3_23_x64`: Alpine Linux 3.23 cloud image
/// - `ubuntu_2404_server_x64`: Ubuntu Linux 24.04 cloudimg from Canonical
/// - `ubuntu_2504_server_x64`: Ubuntu Linux 25.04 cloudimg from Canonical
/// - `windows_datacenter_core_2022_x64`: Windows Server Datacenter Core 2022 from the Azure Marketplace
/// - `windows_datacenter_core_2025_x64`: Windows Server Datacenter Core 2025 from the Azure Marketplace
/// - `windows_datacenter_core_2025_x64_prepped`: Windows Server Datacenter Core 2025 from the Azure Marketplace,
///   pre-prepped with the pipette guest agent configured.
/// - `windows_datacenter_core_2022_x64_no_vmbus_prepped`: Windows Server Datacenter Core 2022,
///   pre-prepped with NetKVM driver and TCP pipette transport for no-vmbus testing.
/// - `freebsd_13_2_x64`: FreeBSD 13.2 from the FreeBSD Project
///
/// Valid aarch64 VHD options are:
/// - `alpine_3_23_aarch64`: Alpine Linux 3.23 cloud image
/// - `ubuntu_2404_server_aarch64`: Ubuntu Linux 24.04 cloudimg from Canonical
/// - `windows_11_enterprise_aarch64`: Windows 11 Enterprise from the Azure Marketplace
///
/// Valid x64 ISO options are:
/// - `freebsd_13_2_x64`: FreeBSD 13.2 installer from the FreeBSD Project
///
/// Valid Linux direct options are:
/// - `snp`: Boot an SNP-isolated guest from an IGVM file (x64 only).
///
/// Valid OpenHCL UEFI options are:
/// - `nvme`: Attach the boot drive via NVMe assigned to VTL2.
/// - `vbs`: Use VBS isolation.
/// - `snp`: Use SNP isolation.
/// - `tdx`: Use TDX isolation.
///
/// Each configuration can be optionally followed by a square-bracketed, comma-separated
/// list of additional artifacts required for that particular configuration.
///
/// Nested tests can be defined by wrapping the necessary information with `nested(...)`:
/// - The L1 and L2 configs, as defined above.
/// - The function that creates the L1 VM host.
/// - The information necessary to run the L2 test inside of the L1.
///
/// ```rust,ignore
/// nested(
///     (my_vm_host, l1_config),
///     (NEXTEST_ARCHIVE_WITH_NESTED_TEST, "test_binary", "test::module::path", l2_config),
/// ),
/// ```
///
/// The L1 tuple optionally accepts `requires(...)` after its config to require
/// host capabilities independently of the L2 test, for example
/// `(my_vm_host, l1_config, requires(nested_reset))`.
///
#[proc_macro_attribute]
pub fn vmm_test(
    attr: proc_macro::TokenStream,
    item: proc_macro::TokenStream,
) -> proc_macro::TokenStream {
    let args = ArgsWithOverrides {
        args: parse_macro_input!(attr as Args),
        overrides: ParsedOverrides {
            vmm: None,
            unstable: None,
            ignored: None,
            with_vtl0_pipette: true,
            requires_host_cpu: None,
            requires_capabilities: Vec::new(),
        },
    };
    let item = parse_macro_input!(item as ItemFn);
    make_vmm_test(args, item)
        .unwrap_or_else(|err| err.to_compile_error())
        .into()
}

/// Same options as `vmm_test`, but accepts test-wide attributes in addition to
/// the firmware entries. The attributes are listed first, as plain comma-separated
/// idents, and the firmware entries follow in a trailing `configs(...)` group:
///
/// ```ignore
/// #[vmm_test_with(<attribute>, ..., configs(<firmware entry>, ...))]
/// ```
///
/// The available attributes are:
/// - unstable(reason = "..."): all variants are unstable (failures don't block PRs)
/// - `unstable(on = <backend>, reason = "...")`: OpenVMM variants are unstable only
///   on the selected backend (`mshv`, `kvm`, `whp`, or `hvf`); they still run as
///   stable tests on other backends
/// - ignore(reason = "..."): all variants are ignored (skipped by default)
/// - noagent: don't use pipette in vtl0 for this test
/// - amd: this test only runs on AMD-vendor hosts (skipped otherwise)
/// - intel: this test only runs on Intel-vendor hosts (skipped otherwise)
/// - hyperv: use hyperv as the vmm
/// - openvmm: use openvmm as the vmm
/// - requires(...): required capabilities (see below)
///
/// `unstable` and `ignore` can also be applied to a single config by wrapping
/// it: `unstable(reason = "...", <config>)` / `ignore(reason = "...", <config>)`.
/// A per-config wrapper cannot itself be nested inside another.
/// The `on` selector is only supported in the test-wide `unstable` attribute,
/// not in a per-config wrapper.
///
/// `requires(...)` lists capabilities the test needs. Petri auto-detects some
/// capabilities, such as `vpci`, and execution environments can advertise
/// capabilities via the `PETRI_CAPABILITIES` environment variable. When a
/// required capability is not available, the test is skipped, so it
/// self-excludes on any host that cannot provide it. Capability availability
/// is evaluated in the context of each config's resolved VMM.
///
/// By convention the vmm (if specified) comes first and `configs(...)` comes
/// last; both are enforced.
///
/// example: #[vmm_test_with(noagent, configs(linux_direct_x64, ...))]
/// example: #[vmm_test_with(openvmm, requires(test_disk), configs(linux_direct_aarch64))]
/// example: #[vmm_test_with(openvmm, amd, configs(linux_direct_x64))]
#[proc_macro_attribute]
pub fn vmm_test_with(
    attr: proc_macro::TokenStream,
    item: proc_macro::TokenStream,
) -> proc_macro::TokenStream {
    let args = parse_macro_input!(attr as ArgsWithOverrides);
    let item = parse_macro_input!(item as ItemFn);
    make_vmm_test(args, item)
        .unwrap_or_else(|err| err.to_compile_error())
        .into()
}

/// Same options as `vmm_test`, but only for OpenVMM tests
// TODO: remove this and replace occurrences with `vmm_test_with`
#[proc_macro_attribute]
pub fn openvmm_test(
    attr: proc_macro::TokenStream,
    item: proc_macro::TokenStream,
) -> proc_macro::TokenStream {
    let args = ArgsWithOverrides {
        args: parse_macro_input!(attr as Args),
        overrides: ParsedOverrides {
            vmm: Some(Vmm::OpenVmm),
            unstable: None,
            ignored: None,
            with_vtl0_pipette: true,
            requires_host_cpu: None,
            requires_capabilities: Vec::new(),
        },
    };
    let item = parse_macro_input!(item as ItemFn);
    make_vmm_test(args, item)
        .unwrap_or_else(|err| err.to_compile_error())
        .into()
}

/// Same options as `vmm_test`, but only for OpenVMM tests and without using pipette in VTL0.
// TODO: remove this and replace occurrences with `vmm_test_with`
#[proc_macro_attribute]
pub fn openvmm_test_no_agent(
    attr: proc_macro::TokenStream,
    item: proc_macro::TokenStream,
) -> proc_macro::TokenStream {
    let args = ArgsWithOverrides {
        args: parse_macro_input!(attr as Args),
        overrides: ParsedOverrides {
            vmm: Some(Vmm::OpenVmm),
            unstable: None,
            ignored: None,
            with_vtl0_pipette: false,
            requires_host_cpu: None,
            requires_capabilities: Vec::new(),
        },
    };
    let item = parse_macro_input!(item as ItemFn);
    make_vmm_test(args, item)
        .unwrap_or_else(|err| err.to_compile_error())
        .into()
}

fn make_vmm_test(args: ArgsWithOverrides, item: ItemFn) -> syn::Result<TokenStream> {
    let args = args.resolve()?;

    let original_args = match item.sig.inputs.len() {
        1 => quote! {config},
        2 => quote! {config, extra_deps},
        3 => quote! {config, extra_deps, driver },
        _ => {
            return Err(Error::new(
                item.sig.inputs.span(),
                "expected 1, 2, or 3 arguments (the PetriVmConfig, ArtifactResolver, and Driver)",
            ));
        }
    };

    let with_vtl0_pipette = args.with_vtl0_pipette.to_token_stream();

    let original_name = &item.sig.ident;
    let mut tests = TokenStream::new();
    // FUTURE: compute all this in code instead of in the macro.
    for mut config in args.configs {
        let no_nested_test = quote!(None);
        if let Some(mut nested_config) = config.nested_config {
            let name = format!(
                "{}_{}_on_{}_{}",
                nested_config.l2_config.name_prefix(),
                original_name,
                config.l1_config.name_prefix(),
                nested_config.test_fn,
            );
            let archive = nested_config.archive_artifact.to_token_stream();
            let inner_name = format!("nested_{name}");
            let test_module = nested_config.test_module;
            let inner_module = nested_config.inner_module;
            let nested_test = quote! {{
                const NAME: &'static str = concat!(#inner_module, "::", #inner_name);
                resolver.require_nested(#archive, NAME);
                Some(::petri::NestedTestDeps::new(
                    #archive,
                    #test_module,
                    NAME,
                ))
            }};
            let l1_args = if config.l1_config.extra_deps.is_empty() {
                quote! {config}
            } else {
                quote! {config, extra_deps}
            };
            config.l1_config.ignored = nested_config.l2_config.ignored.take();
            // The L1 config can only carry an auto-injected marker (e.g. Hyper-V VBS).
            config.l1_config.unstable = nested_config
                .l2_config
                .unstable
                .take()
                .or(config.l1_config.unstable);
            tests.extend(make_vmm_test_config(
                &name,
                &nested_config.test_fn.to_token_stream(),
                &l1_args,
                config.l1_config,
                &true.to_token_stream(),
                &nested_test,
            ));
            nested_config.l2_config.ignored = Some("always ignore l2 tests".into());
            tests.extend(make_vmm_test_config(
                &inner_name,
                &original_name.to_token_stream(),
                &original_args,
                nested_config.l2_config,
                &with_vtl0_pipette,
                &no_nested_test,
            ));
        } else {
            let name = format!("{}_{original_name}", config.l1_config.name_prefix());
            tests.extend(make_vmm_test_config(
                &name,
                &original_name.to_token_stream(),
                &original_args,
                config.l1_config,
                &with_vtl0_pipette,
                &no_nested_test,
            ));
        }
    }

    Ok(quote! {
        ::petri::multitest!(vec![#tests]);
        #item
    })
}

fn make_vmm_test_config(
    name: &String,
    original_name: &TokenStream,
    original_args: &TokenStream,
    config: ResolvedConfig,
    with_vtl0_pipette: &TokenStream,
    nested_test: &TokenStream,
) -> TokenStream {
    // Build requirements based on the configuration and resolved VMM
    let requirements = build_requirements(
        &config.firmware,
        config.vmm,
        config.requires_host_cpu,
        &config.requires_capabilities,
    );

    // Now move the values for the FirmwareAndArch and extra_deps
    let extra_deps = config.extra_deps;

    let firmware = FirmwareAndArch {
        firmware: config.firmware,
        arch: config.arch,
    };
    let arch = arch_to_tokens(config.arch);

    let (cfg_conditions, backend) = match config.vmm {
        Vmm::HyperV => (
            quote!(#[cfg(windows)]),
            quote!(::petri::hyperv::HyperVPetriBackend),
        ),
        Vmm::OpenVmm => (quote!(), quote!(::petri::openvmm::OpenVmmPetriBackend)),
        Vmm::Qemu => (quote!(), quote!(::petri::qemu::QemuPetriBackend)),
    };

    let remote_access = match config.vmm {
        Vmm::HyperV => quote!(::petri::RemoteAccess::LocalOnly),
        Vmm::OpenVmm => quote!(::petri::RemoteAccess::Allow),
        Vmm::Qemu => quote!(::petri::RemoteAccess::LocalOnly),
    };

    let petri_vm_config =
        quote!(::petri::PetriVmBuilder::<#backend>::new(params, artifacts, &driver)?);
    let unstable = match &config.unstable {
        Some(Unstable {
            reason,
            on: Some(hypervisor),
        }) => quote!(.unstable_on(
            #reason,
            ::petri::requirements::TestRequirement::OpenVmmHypervisor(#hypervisor)
        )),
        Some(Unstable { reason, on: None }) => quote!(.unstable(#reason)),
        None => quote!(),
    };
    let ignore = if config.ignored.is_some() {
        quote!(.ignore())
    } else {
        quote!()
    };

    quote! {
        #cfg_conditions
        ::petri::SimpleTest::new_async(
            #name,
            |resolver| {
                let firmware = #firmware;
                let arch = #arch;
                let extra_deps = (#(resolver.require(#extra_deps),)*);
                let artifacts = ::petri::PetriVmArtifacts::<#backend>::new_maybe_nested(
                    resolver,
                    firmware,
                    arch,
                    #with_vtl0_pipette,
                    #nested_test,
                )?;
                Some((artifacts, extra_deps))
            },
            async |params, driver, (artifacts, extra_deps)| {
                let config = #petri_vm_config;
                #original_name(#original_args).await
            },
        )
        .requirements(#requirements)
        .remote_access(#remote_access)
        #unstable
        #ignore
        .into(),
    }
}

// Helper to build requirements TokenStream for firmware and resolved VMM
fn build_requirements(
    firmware: &Firmware,
    resolved_vmm: Vmm,
    requires_host_cpu: Option<HostCpu>,
    requires_capabilities: &[&'static str],
) -> TokenStream {
    let mut requirement_expr: TokenStream = quote!(::petri::requirements::TestRequirement::Any);
    let vmm = match resolved_vmm {
        Vmm::OpenVmm => quote!(::petri::requirements::VmmType::OpenVmm),
        Vmm::HyperV => quote!(::petri::requirements::VmmType::HyperV),
        Vmm::Qemu => quote!(::petri::requirements::VmmType::Qemu),
    };

    if let Some(isolation) = firmware.isolation() {
        let variant = isolation.variant();
        requirement_expr = quote!(#requirement_expr.and(
            ::petri::requirements::TestRequirement::Isolation {
                isolation: ::petri::requirements::IsolationType::#variant,
                vmm: #vmm,
            }
        ));
        if resolved_vmm == Vmm::HyperV && matches!(isolation, IsolationType::Vbs) {
            requirement_expr = quote!(#requirement_expr.and(
                ::petri::requirements::TestRequirement::ExecutionEnvironment(
                    ::petri::requirements::ExecutionEnvironment::Baremetal
                )
            ));
        }
    }

    if let Some(cpu) = requires_host_cpu {
        let req = quote!(::petri::requirements::TestRequirement);
        let requirement = match cpu {
            HostCpu::Amd => quote!(#req::Vendor(::petri::requirements::Vendor::Amd)),
            HostCpu::Intel => quote!(#req::Vendor(::petri::requirements::Vendor::Intel)),
            HostCpu::AmdMilanOrGenoa => quote!(#req::amd_milan_or_genoa()),
        };
        requirement_expr = quote!(#requirement_expr.and(#requirement));
    }

    for capability in requires_capabilities {
        requirement_expr = quote!(#requirement_expr.and(
            ::petri::requirements::TestRequirement::RequiresCapability {
                name: #capability,
                vmm: #vmm,
            }
        ));
    }

    quote!(
        ::petri::requirements::TestCaseRequirements::new(#requirement_expr)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn expand(attr: TokenStream) -> syn::Result<String> {
        let args = syn::parse2::<ArgsWithOverrides>(attr)?;
        let item = syn::parse_quote! {
            async fn restore(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
                Ok(())
            }
        };
        let output = make_vmm_test(args, item)?;
        syn::parse2::<syn::File>(output.clone())?;
        Ok(output.to_string())
    }

    #[test]
    fn legacy_hcl_isolation_is_independent_of_host_cpu() -> syn::Result<()> {
        let cpu = quote!(::petri::requirements::TestRequirement::amd_milan_or_genoa()).to_string();

        for (option, isolation) in [(quote!(snp), quote!(Snp)), (quote!(tdx), quote!(Tdx))] {
            let config = quote!(configs(legacy_hcl_uefi_x64[#option](none)));
            let output = expand(quote!(hyperv, #config))?;
            let constructor = quote!(::petri::Firmware::legacy_hcl_uefi(
                ::petri::UefiGuest::None, ::petri::IsolationType::#isolation
            ));
            let requirement = quote!(::petri::requirements::TestRequirement::Isolation {
                isolation: ::petri::requirements::IsolationType::#isolation,
                vmm: ::petri::requirements::VmmType::HyperV,
            });
            assert!(output.contains(&constructor.to_string()));
            assert!(output.contains(&requirement.to_string()));
            assert!(!output.contains(&cpu));
            assert!(expand(quote!(hyperv, amd_milan_or_genoa, #config))?.contains(&cpu));
        }
        Ok(())
    }

    #[test]
    fn test_wide_instability_selects_the_backend() {
        for (backend, variant) in [
            (quote!(mshv), quote!(Mshv)),
            (quote!(kvm), quote!(Kvm)),
            (quote!(whp), quote!(Whp)),
            (quote!(hvf), quote!(Hvf)),
        ] {
            let output = expand(quote! {
                openvmm, unstable(on = #backend, reason = "backend issue",),
                configs(linux_direct_x64)
            })
            .unwrap();
            let requirement = quote! {
                ::petri::requirements::TestRequirement::OpenVmmHypervisor(
                    ::petri::requirements::OpenVmmHypervisor::#variant
                )
            };
            assert!(
                output.contains(&quote!(.unstable_on("backend issue", #requirement)).to_string())
            );
        }
    }

    #[test]
    fn per_config_instability_replaces_the_whole_list_condition() {
        let output = expand(quote! {
            openvmm, unstable(on = mshv, reason = "outer"),
            configs(unstable(reason = "inner", linux_direct_x64))
        })
        .unwrap();
        assert!(output.contains(&quote!(.unstable("inner")).to_string()));
        assert!(!output.contains("unstable_on"));
        assert!(!output.contains("Mshv"));
    }

    #[test]
    fn hyperv_vbs_is_automatically_unstable() {
        let auto = quote!(.unstable(#HYPERV_VBS_UNSTABLE_REASON)).to_string();

        let output = expand(quote! {
            configs(hyperv_openhcl_uefi_x64[vbs](vhd(ubuntu_2504_server_x64)))
        })
        .unwrap();
        assert!(output.contains(&auto));

        let output = expand(quote! {
            configs(unstable(
                reason = "explicit",
                hyperv_openhcl_uefi_x64[vbs](vhd(ubuntu_2504_server_x64))
            ))
        })
        .unwrap();
        assert!(output.contains(&quote!(.unstable("explicit")).to_string()));
        assert!(!output.contains(&auto));

        for config in [
            quote!(openvmm_openhcl_uefi_x64[vbs](vhd(ubuntu_2504_server_x64))),
            quote!(hyperv_openhcl_uefi_x64[snp](vhd(ubuntu_2504_server_x64))),
            quote!(hyperv_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))),
        ] {
            let output = expand(quote!(configs(#config))).unwrap();
            assert!(!output.contains(".unstable"), "{config}");
        }
    }

    #[test]
    fn nested_hyperv_vbs_l1_keeps_automatic_instability() {
        let auto = quote!(.unstable(#HYPERV_VBS_UNSTABLE_REASON)).to_string();
        let expand_nested = |l2| {
            let output = expand(quote! {
                configs(nested(
                    (vm_host, hyperv_openhcl_uefi_x64[vbs](vhd(ubuntu_2504_server_x64))),
                    (ARCHIVE, "tests", "multiarch", #l2),
                ))
            })
            .unwrap();
            // Each generated test contains exactly one `SimpleTest`; the outer
            // (L1) test is emitted before the inner (L2) one.
            let tests = output
                .split("SimpleTest")
                .skip(1)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert_eq!(tests.len(), 2);
            (tests[0].clone(), tests[1].clone())
        };

        let (outer, inner) = expand_nested(quote!(openvmm_linux_direct_x64));
        assert!(outer.contains(&auto));
        assert!(!inner.contains(".unstable"));
        assert!(inner.contains(&quote!(.ignore()).to_string()));

        let (outer, inner) = expand_nested(quote!(unstable(
            reason = "explicit",
            openvmm_linux_direct_x64
        )));
        assert!(outer.contains(&quote!(.unstable("explicit")).to_string()));
        assert!(!outer.contains(&auto));
        assert!(!inner.contains(".unstable"));
        assert!(inner.contains(&quote!(.ignore()).to_string()));
    }

    #[test]
    fn unconditional_instability_and_ignore_keep_their_syntax() {
        let output = expand(quote! {
            openvmm, unstable(reason = "all hosts",),
            configs(ignore(reason = "not ready", linux_direct_x64,))
        })
        .unwrap();
        assert!(output.contains(&quote!(.unstable("all hosts")).to_string()));
        assert!(output.contains(&quote!(.ignore()).to_string()));
    }

    #[test]
    fn invalid_conditional_instability_is_rejected() {
        for attr in [
            quote! {
                openvmm, unstable(on = mshv), configs(linux_direct_x64)
            },
            quote! {
                openvmm, unstable(on = unknown_backend, reason = "backend issue"),
                configs(linux_direct_x64)
            },
            quote! {
                openvmm, unstable(reason = "one"), unstable(on = mshv, reason = "two"),
                configs(linux_direct_x64)
            },
            quote! {
                openvmm, configs(unstable(on = mshv, reason = "backend issue", linux_direct_x64))
            },
            quote! {
                openvmm, configs(unstable(reason = "backend issue", on = mshv, linux_direct_x64))
            },
            quote! {
                openvmm, unstable(reason = "backend issue", when = requirement),
                configs(linux_direct_x64)
            },
            quote! {
                openvmm, unstable(on = TestRequirement::Any, reason = "backend issue"),
                configs(linux_direct_x64)
            },
            quote! {
                hyperv, unstable(on = mshv, reason = "backend issue"),
                configs(linux_direct_x64)
            },
            quote! {
                qemu, unstable(on = mshv, reason = "backend issue"),
                configs(linux_direct_x64)
            },
        ] {
            assert!(expand(attr).is_err());
        }
    }

    #[test]
    fn mshv_is_a_first_class_uefi_guest() -> syn::Result<()> {
        let args =
            syn::parse_str::<ArgsWithOverrides>("openvmm, configs(uefi_x64(mshv))")?.resolve()?;
        assert_eq!(
            args.configs[0].l1_config.name_prefix(),
            "openvmm_uefi_x64_mshv"
        );
        assert!(matches!(
            args.configs[0].l1_config.firmware,
            Firmware::Uefi(UefiGuest::Mshv)
        ));
        assert_eq!(
            args.configs[0].l1_config.requires_capabilities,
            [capabilities::NESTED_MSHV]
        );
        Ok(())
    }

    #[test]
    fn mshv_rejects_unsupported_architecture_backend_and_openhcl() {
        for input in [
            "openvmm, configs(uefi_aarch64(mshv))",
            "hyperv, configs(uefi_x64(mshv))",
            "qemu, configs(uefi_x64(mshv))",
            "openvmm, configs(openhcl_uefi_x64(mshv))",
        ] {
            assert!(
                syn::parse_str::<ArgsWithOverrides>(input)
                    .and_then(|args| args.resolve())
                    .is_err(),
                "{input}"
            );
        }
    }
}
