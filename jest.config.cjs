module.exports = {
    // ESM mode: the library and @noble/* are ESM-only. Requires
    // NODE_OPTIONS=--experimental-vm-modules (see the "test" script).
    preset: 'ts-jest/presets/default-esm',
    extensionsToTreatAsEsm: ['.ts'],
    testEnvironment: 'node',
    testRegex: '/tests/.*\\.(test|spec)?\\.(ts|tsx)$',
    moduleFileExtensions: ['ts', 'tsx', 'js', 'jsx', 'json', 'node'],
    // TS source uses extensionless relative imports; map any explicit .js
    // import specifiers back to the TS sources.
    moduleNameMapper: {
        '^(\\.{1,2}/.*)\\.js$': '$1',
    },
    transform: {
        '^.+\\.tsx?$': ['ts-jest', { useESM: true }],
    },
};