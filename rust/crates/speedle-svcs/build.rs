use std::{env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let root = PathBuf::from("../../..");
    for api in ["pms", "ads"] {
        let dir = root.join(format!("pkg/svcs/{api}grpc/pb"));
        let files = [dir.join("messages.proto"), dir.join("service.proto")];
        for file in &files {
            println!("cargo:rerun-if-changed={}", file.display());
        }
        let generated = out.join(format!("{api}_pb"));
        fs::create_dir_all(&generated)?;
        // The services import messages by repository-relative path. Resolve that
        // path first so protoc sees each message file under only one name.
        let mut builder = tonic_build::configure();
        if api == "ads" {
            // Go's encoding/json uses the original protobuf field names.
            builder = builder
                .type_attribute(".", "#[derive(serde::Serialize)]")
                .type_attribute(".", "#[serde(rename_all = \"camelCase\")]")
                .field_attribute(
                    ".",
                    "#[serde(skip_serializing_if = \"crate::audit::is_default\")]",
                );
            for field in [
                "ID",
                "Name",
                "Status",
                "Effect",
                "Roles",
                "Principals",
                "Resources",
                "ResourceExpressions",
                "Condition",
                "ConditionExpression",
                "EvaluationResult",
            ] {
                builder = builder.field_attribute(field, format!("#[serde(rename = {field:?})]"));
            }
        }
        builder
            .emit_rerun_if_changed(false)
            .out_dir(generated)
            .file_descriptor_set_path(out.join(format!("{api}_descriptor.bin")))
            .compile_protos(&files, &[root.clone(), dir])?;
    }
    Ok(())
}
