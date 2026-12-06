use std::path::PathBuf;

fn main() {
    let candidates = [PathBuf::from("proto"), PathBuf::from("../swii.sh-proto")];
    let proto_dir = candidates
        .into_iter()
        .find(|p| p.join("edge.proto").exists() && p.join("connect.proto").exists())
        .expect("proto directory not found at ./proto or ../swii.sh-proto");

    println!("cargo:rerun-if-changed={}", proto_dir.join("edge.proto").display());
    println!("cargo:rerun-if-changed={}", proto_dir.join("connect.proto").display());

    prost_build::Config::new()
        .compile_protos(
            &[
                proto_dir.join("edge.proto"),
                proto_dir.join("connect.proto"),
            ],
            &[&proto_dir],
        )
        .expect("Failed to compile protobuf definitions");
}
