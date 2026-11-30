#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = atomium_guestd::linux::main_entry() {
        eprintln!("guestd rejected operation: {:?}", error.kind());
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("guestd requires Linux");
    std::process::exit(1);
}
