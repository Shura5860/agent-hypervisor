#![no_std]

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessEventKind {
    Fork = 1,
    Exec = 2,
    Exit = 3,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessEvent {
    pub pid: u32,
    pub ppid: u32,
    pub tgid: u32,
    pub kind: u32,
    pub timestamp_ns: u64,
    pub exit_code: i32,
    pub _pad: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_event_layout_is_stable() {
        assert_eq!(core::mem::size_of::<ProcessEvent>(), 32);
    }
}
