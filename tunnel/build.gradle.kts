@file:Suppress("UnstableApiUsage")

import org.gradle.api.tasks.testing.logging.TestLogEvent

val pkg: String = providers.gradleProperty("wireguardPackageName").get()

plugins {
    alias(libs.plugins.android.library)
}

android {
    compileSdk = 33
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    namespace = "${pkg}.tunnel"
    defaultConfig {
        minSdk = 21
    }
    // Don't build any native libs, WireGuard Go is supplied via the go-vpn-lib.
    // The code is commented out and not removed to make it easier to see and handle conflicts when updating.
//    externalNativeBuild {
//        cmake {
//            path("tools/CMakeLists.txt")
//        }
//    }
    testOptions.unitTests.all {
        it.testLogging { events(TestLogEvent.PASSED, TestLogEvent.SKIPPED, TestLogEvent.FAILED) }
    }
    buildTypes {
        all {
//            externalNativeBuild {
//                cmake {
//                    targets("libwg-go.so", "libwg.so", "libwg-quick.so")
//                    arguments("-DGRADLE_USER_HOME=${project.gradle.gradleUserHomeDir}")
//                }
//            }
        }
        release {
//            externalNativeBuild {
//                cmake {
//                    arguments("-DANDROID_PACKAGE_NAME=${pkg}")
//                }
//            }
        }
        debug {
//            externalNativeBuild {
//                cmake {
//                    arguments("-DANDROID_PACKAGE_NAME=${pkg}.debug")
//                }
//            }
        }
    }
    lint {
        disable += "LongLogTag"
        disable += "NewApi"
    }
}

dependencies {
    implementation(libs.androidx.annotation)
    implementation(libs.androidx.collection)
    compileOnly(libs.jsr305)
    // go-vpn-lib provides the proxy-based WgAndroid API.
    // Copy a local build here, or let CI download a pinned release.
    compileOnly(files("libs/go-vpn-lib.aar"))
    testImplementation(libs.junit)
}
