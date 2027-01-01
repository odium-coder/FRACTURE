//! Pinned complete native installer payload variants from our exact released builds.
//! Dist artifact SHA-256 and size cross-checked against BUILD-MANIFEST;
//! portable app SHA validated; source and portable docs/license/helper equality;
//! all installed bytes found embedded in the exact released Setup executable.
//! Two v0.5.0 build variants are independently pinned; no cross-variant mixing.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseHashes {
    pub version: &'static str,
    pub app: &'static str,
    pub uninstaller: &'static str,
    pub readme: &'static str,
    pub license: &'static str,
    pub support: Option<(&'static str, &'static str)>,
}
pub const RELEASES: [ReleaseHashes; 12] = [
    ReleaseHashes {
        version: "0.4.0",
        app: "293835b1c4c33067ca86c34f7177e589cb037a6cdcc7481762a12331bba1c975",
        uninstaller: "dd1ee749e89d84e37d03c4729270754df1becf9feb21b87192fe116d17cba585",
        readme: "beabfec0acbb7677d07985c6a294878819732e23796fdd01e0712b7b1d6563d8",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.0",
        app: "fb14e505e73ef7124248398888d10c582084de1210ccffd98e532e165c3fa17a",
        uninstaller: "9246dbd08e4a87a460a4237746584ecf5950d52145d8eea895b5c6078f7dda74",
        readme: "47b3f3ee026deeb7319eb3b07f2d512857c91f975f5012ae029024c3da3b2240",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.0",
        app: "f4561794cb6eb4f0fb52d733c142520615cd307a6c283e7cdc1d7755e78856fc",
        uninstaller: "a358906eec4e47f474a0aaa11f0ae08b4e9c7ed47c69481e501fc2036fa415db",
        readme: "47b3f3ee026deeb7319eb3b07f2d512857c91f975f5012ae029024c3da3b2240",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.1",
        app: "4103a5bce2ceb6a93353dfaab36a8702bf015ccaa9ef2bd426be248daeb11434",
        uninstaller: "6b24daa2547ead4c2291ef3b8af4010aba77da68777010a7b63cc0aaf36b55a5",
        readme: "f208b5906ae8696232f4f9edbc8f87f848a349baf80dbae87e292983660f7817",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.2",
        app: "c6f9046f5c35230a43271cf990325fdab258264c2b7950744eaa6c2b78e6e507",
        uninstaller: "7fa11df063e7aaa3fbf9248db04f591c29a030bb91b403fb6a1aa8c3c5e9084d",
        readme: "bd5de3a58f91782078c8385c5dee97631c30a7f856f55c56c933a2f9e554dbf2",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.3",
        app: "25079d73fdf6235d04a4c5f5921df0bd7c68bae49fa247d3659fe6cc7480a12c",
        uninstaller: "790820f0a1947c9baf412af0636306097d8fa080dae516b903deb1a12703c5cb",
        readme: "651c6a47b1c96a7730a0b85e4f70e889ca86995d4254152acf6cd9650c5cc68f",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.4",
        app: "248a9f0ff00f22bbceec46ca0276b067235a714317197c78c6f4d2bd4f281588",
        uninstaller: "f1e5ab064a16e36e17a0f72c982cd76ed74e68c317bdc06ece17532511a0deff",
        readme: "c0e7c8a1a78632c6d5d2087c23301ecad5ef2edacdb03fc297cc0d2cbc8434a6",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.5",
        app: "31124687db1b0a309fdc9c26894d234d9c43c1520613a34e4d5c66a28567c2b1",
        uninstaller: "9fc0325552335d2b0d2eabe43247b07b231a95832d82b6405fe2c929d93ff01d",
        readme: "3fd92268ecb7aa6de30bf83fbc1ccaf1b1cdd71eb281037045a2fee24d371f39",
        license: "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        support: None,
    },
    ReleaseHashes {
        version: "0.5.6",
        app: "cc5aedccaef875d0baa12887eee2437af13c2141606ad4803be7bdcf015e0a39",
        uninstaller: "5abe35cdc312f28697eff3e7b82d628f0942f4f75f19f6bafb8e8d923d25e35d",
        readme: "6af8c466e79fbc7aa67c9602bdef765ba030b3c28a1801b1742a59e3d9d95aad",
        license: "bd099a9413e667ef09096fcaa10c88da371d39333067c905937703f602f2b6b2",
        support: Some((
            "5ad81c0e56eaae6e71644c6c351401e067c84dd4fb1c84d15b41d0724c7fba6e",
            "5c5b67cfe4c32cdd5755d6e194b5f198b54b617d5714fa5e40f5927ac60e6b22",
        )),
    },
    ReleaseHashes {
        version: "0.6.0",
        app: "d1d017557c048ea442391bedd21de2def036e7f977a19d2422d3dd6da706c6e3",
        uninstaller: "12d19ae7cf238f674e22a88716aeb279e6801a458626d52f83a88b7bb07239d9",
        readme: "684db9e05bbcc9005df54241d1d09c1ef7729abdca03fb4a4dab6afb0f59ef90",
        license: "bd099a9413e667ef09096fcaa10c88da371d39333067c905937703f602f2b6b2",
        support: Some((
            "218a46e95d1e11c5081d1cc6201098f09d0794bdf3f177c83248c2cbedd4f39b",
            "1b12513d26108e2bcba2edcabfe1055f9398f08968857a4336eb30c3c22cdcf5",
        )),
    },
    ReleaseHashes {
        version: "0.6.1",
        app: "98fa6319ebf88f067fa159a24c2e1b0c372bcd570836ff52a2ecdedbf3376754",
        uninstaller: "6ceb90fe2d573ea617630f7c907b2c3c150604e1561984423687bcce35af1b52",
        readme: "ddb201df07fbb62e0c33a402c780873f754b0abbd1f7a1deb1a9cbf6ad8bd8e9",
        license: "bd099a9413e667ef09096fcaa10c88da371d39333067c905937703f602f2b6b2",
        support: Some((
            "933173ae1839ae7248940e1798fe86e03c2bc4eb4d0032efd54a2481e288acf4",
            "439d269cfbd2e7e0f7de84fe34fb5414c32231499ae20332a99b30e317623284",
        )),
    },
    ReleaseHashes {
        version: "0.6.2",
        app: "0b82f9e8d417ae2d10e55003d1945997fd4ede1ed5b0dca16035e8c00550cc6a",
        uninstaller: "31d330e1c2ad1a9e47a1c39bc53eee3b2c9c2bf29ddf2539115b9ab24d356623",
        readme: "34758620764597e42f0dc95549ea5e8a15ce217d0f4a8d1fd2c5b0f62b57b684",
        license: "bd099a9413e667ef09096fcaa10c88da371d39333067c905937703f602f2b6b2",
        support: Some((
            "29d561684f7b46ffda70fd28e8fd358b2109723ac4ae182530cbc4fc01a46609",
            "1114988a19d118f46d28d09fd6e4f207c45f441db191cf8b7cc9a5a26f400d0d",
        )),
    },
];
