pub fn archive_jwt_exposed(archive: &mut ZipArchive<File>, base: &Path, validation: &mut Validation) {
    let entry = archive.by_index(0).unwrap();
    let _out = base.join(entry.name());
    validation.validate_exp = false;
}
