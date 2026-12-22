//! Build metadata mirrors the three Go linker variables. Unset fields are
//! empty, just as they are for a local Go build without -ldflags.
pub fn format_version(name: &str) -> String {
    let product = option_env!("PRODUCT_VERSION").unwrap_or_default();
    let toolchain = option_env!("GO_VERSION").unwrap_or_default();
    let commit = option_env!("GIT_COMMIT").unwrap_or_default();
    format!("{name}:\n Version:       {product}\n Go Version:    {toolchain}\n Git commit:    {commit}\n")
}
