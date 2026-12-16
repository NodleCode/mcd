// The publish tests embed the directory's migrations with `sqlx::migrate!`, and Cargo does not
// watch that directory on its own, so a new migration would leave the tests on the old schema.
fn main() {
    println!("cargo:rerun-if-changed=../directory/migrations");
}
