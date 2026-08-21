use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cff::recover_cff;
use crate::handler::{HandlerRecovery, SourceRecovery};
use crate::linear::recover_linear;
use crate::mba::recover_mba;
use crate::opaque::recover_opaque;
use crate::pe::PeImage;
use crate::vm::{VmSegment, discover_segments};

#[test]
#[ignore = "requires the local binprotect corpus"]
fn full_fixture_matches_golden_counts() {
    let bytes = read_corpus("protected/fixture-all.exe");
    let image = PeImage::parse(&bytes).expect("parse fixture-all.exe");
    let discovery = discover_segments(&image).expect("discover fixture VM segments");

    assert_vm_recovery(&discovery.segments, 26, 62);

    let cff = recover_cff(&image, &discovery.segments).expect("recover fixture CFF");
    let cff_states = cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.states.len())
        .sum::<usize>();
    let cff_edges = cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.edges.len())
        .sum::<usize>();

    assert_eq!(cff.dispatchers.len(), 2);
    assert_eq!(cff_states, 7);
    assert_eq!(cff_edges, 1);
    assert_eq!(
        recover_opaque(&image, &discovery.segments)
            .unwrap()
            .predicates
            .len(),
        10
    );
    assert_eq!(
        recover_linear(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        30
    );
    assert_eq!(
        recover_mba(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        63
    );
}

#[test]
#[ignore = "requires the local binprotect corpus"]
fn randomized_vm_variants_have_the_same_lift() {
    let mut expected = None;

    for index in 1..=5 {
        let bytes = read_corpus(&format!("randomized/vm-{index:02}.exe"));
        let image = PeImage::parse(&bytes).expect("parse randomized VM fixture");
        let discovery = discover_segments(&image).expect("discover randomized VM segments");

        assert_vm_recovery(&discovery.segments, 19, 55);

        let fingerprint = semantic_fingerprint(&discovery.segments);
        if let Some(expected) = &expected {
            assert_eq!(
                &fingerprint, expected,
                "vm-{index:02} changed the recovered lift"
            );
        } else {
            expected = Some(fingerprint);
        }
    }
}

#[test]
#[ignore = "requires locally generated real-world samples"]
fn real_world_samples_match_golden_counts() {
    let whoami = analyze_vm("real-world/protected/whoami-vm-only.exe");
    assert_vm_recovery(&whoami, 3_554, 5_443);

    let xxhsum_vm = analyze_vm("real-world/protected/xxhsum-vm.exe");
    assert_vm_recovery(&xxhsum_vm, 1_132, 2_312);

    let bytes = read_corpus("real-world/protected/xxhsum-all.exe");
    let image = PeImage::parse(&bytes).expect("parse fully protected xxhsum");
    let discovery = discover_segments(&image).expect("discover fully protected xxhsum VM segments");
    assert_vm_recovery(&discovery.segments, 3_494, 4_674);

    let cff = recover_cff(&image, &discovery.segments).expect("recover xxhsum CFF");
    let states = cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.states.len())
        .sum::<usize>();
    let edges = cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.edges.len())
        .sum::<usize>();

    assert_eq!(cff.dispatchers.len(), 172);
    assert_eq!(states, 1_577);
    assert_eq!(edges, 1_904);
    assert_eq!(
        recover_opaque(&image, &discovery.segments)
            .unwrap()
            .predicates
            .len(),
        862
    );
    assert_eq!(
        recover_linear(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        2_089
    );
    assert_eq!(
        recover_mba(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        4_490
    );
}

#[test]
#[ignore = "requires the corpus generated with current binprotect main"]
fn current_upstream_samples_match_golden_counts() {
    let bytes = read_current_corpus("protected/freestanding-vm.exe");
    let image = PeImage::parse(&bytes).expect("parse current freestanding-vm.exe");
    let discovery = discover_segments(&image).expect("discover current VM-only segments");
    assert_vm_recovery(&discovery.segments, 31, 44);
    assert_eq!(
        recover_opaque(&image, &discovery.segments)
            .unwrap()
            .predicates
            .len(),
        15
    );

    let bytes = read_current_corpus("protected/freestanding-all.exe");
    let image = PeImage::parse(&bytes).expect("parse current freestanding-all.exe");
    let discovery = discover_segments(&image).expect("discover current full-pass segments");
    assert_vm_recovery(&discovery.segments, 75, 93);
    assert_cff_recovery(&image, &discovery.segments, 2, 16, 16);
    assert_eq!(
        recover_linear(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        297
    );
    assert_eq!(
        recover_mba(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        648
    );

    let bytes = read_current_corpus("protected/current-all.exe");
    let image = PeImage::parse(&bytes).expect("parse current CRT stress sample");
    let discovery = discover_segments(&image).expect("discover current CRT stress segments");
    assert_vm_recovery(&discovery.segments, 16_047, 18_313);
    assert_cff_recovery(&image, &discovery.segments, 3, 83, 82);
    assert_eq!(
        recover_linear(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        1_422
    );
    assert_eq!(
        recover_mba(&image, &discovery.segments)
            .unwrap()
            .recoveries
            .len(),
        3_101
    );
}

fn analyze_vm(relative: &str) -> Vec<VmSegment> {
    let bytes = read_corpus(relative);
    let image = PeImage::parse(&bytes).expect("parse protected corpus sample");
    discover_segments(&image)
        .expect("discover corpus VM segments")
        .segments
}

fn assert_vm_recovery(
    segments: &[VmSegment],
    expected_segments: usize,
    expected_operations: usize,
) {
    let operations = segments
        .iter()
        .flat_map(|segment| &segment.operations)
        .collect::<Vec<_>>();
    let handlers = operations
        .iter()
        .filter(|operation| matches!(operation.handler, HandlerRecovery::Recovered { .. }))
        .count();
    let sources = operations
        .iter()
        .filter(|operation| matches!(operation.source, SourceRecovery::Recovered { .. }))
        .count();

    assert_eq!(segments.len(), expected_segments);
    assert_eq!(operations.len(), expected_operations);
    assert_eq!(handlers, expected_operations);
    assert_eq!(sources, expected_operations);
}

fn assert_cff_recovery(
    image: &PeImage<'_>,
    segments: &[VmSegment],
    expected_dispatchers: usize,
    expected_states: usize,
    expected_edges: usize,
) {
    let cff = recover_cff(image, segments).expect("recover corpus CFF");
    let states = cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.states.len())
        .sum::<usize>();
    let edges = cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.edges.len())
        .sum::<usize>();

    assert_eq!(cff.dispatchers.len(), expected_dispatchers);
    assert_eq!(states, expected_states);
    assert_eq!(edges, expected_edges);
}

fn semantic_fingerprint(segments: &[VmSegment]) -> Vec<String> {
    segments
        .iter()
        .flat_map(|segment| &segment.operations)
        .map(|operation| match (&operation.handler, &operation.source) {
            (
                HandlerRecovery::Recovered { mnemonic, .. },
                SourceRecovery::Recovered { lifted, .. },
            ) => format!("{mnemonic}\t{lifted}"),
            _ => panic!("operation {} was not fully recovered", operation.index),
        })
        .collect()
}

fn read_corpus(relative: &str) -> Vec<u8> {
    let path = corpus_root().join(Path::new(relative));
    fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn read_current_corpus(relative: &str) -> Vec<u8> {
    let root = env::var_os("BINPROTECT_CURRENT_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../corpus-current"));
    let path = root.join(Path::new(relative));
    fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn corpus_root() -> PathBuf {
    env::var_os("BINPROTECT_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../corpus"))
}
