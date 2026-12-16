// `sqlx::migrate!` embeds `migrations/` at compile time, and Cargo does not watch that directory on
// its own. Without this, adding a migration would leave a cached build serving the old schema.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
