use discord_net_windivert::Driver;
use std::{env, io, path::PathBuf};

fn main() -> io::Result<()> {
    let path = env::args_os().nth(1).ok_or(io::ErrorKind::InvalidInput)?;
    let driver = Driver::load(&PathBuf::from(path))?;
    if driver.has_clients()? {
        return Err(io::Error::other("WinDivert has active clients"));
    }
    // Require a positive control against this DLL and driver before trusting
    // the empty snapshot. This FLOW handle cannot alter any traffic.
    let control = driver.open_filtered_flow("false")?;
    if !driver.has_clients()? {
        return Err(io::Error::other("WinDivert REFLECT self-test failed"));
    }
    drop(control);
    if driver.has_clients()? {
        return Err(io::Error::other("WinDivert client appeared during check"));
    }
    Ok(())
}
