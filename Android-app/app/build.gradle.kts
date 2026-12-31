plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val resolvedVersionCode = (project.findProperty("appVersionCode") as String?)?.toIntOrNull() ?: 1
val resolvedVersionName = (project.findProperty("appVersionName") as String?) ?: "1.0.0"
val resolvedAppUrl = (project.findProperty("appUrl") as String?) ?: "https://diet-counter.onrender.com"
val resolvedGithubRepo = (project.findProperty("githubRepo") as String?) ?: "parkash70841-hue/Diet-counter"
val resolvedUpdateUrl = "https://raw.githubusercontent.com/$resolvedGithubRepo/main/version.json"

android {
    namespace = "com.prkshfitness.pshdiet"
    compileSdk = 34

    defaultConfig {
        // NEVER change applicationId after publishing — Android uses it + your signing key
        // to allow in-place updates without uninstalling the previous APK.
        applicationId = "com.prkshfitness.pshdiet"
        minSdk = 24
        targetSdk = 34
        versionCode = resolvedVersionCode
        versionName = resolvedVersionName

        buildConfigField("String", "APP_URL", "\"$resolvedAppUrl\"")
        buildConfigField("String", "UPDATE_JSON_URL", "\"$resolvedUpdateUrl\"")
    }

    signingConfigs {
        create("release") {
            val ksPath = System.getenv("KEYSTORE_FILE") ?: "release-keystore.jks"
            val ksFile = file(ksPath)
            if (ksFile.exists()) {
                storeFile = ksFile
                storePassword = System.getenv("KEYSTORE_PASSWORD") ?: ""
                keyAlias = System.getenv("KEY_ALIAS") ?: ""
                keyPassword = System.getenv("KEY_PASSWORD") ?: ""
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            val relSigning = signingConfigs.getByName("release")
            if (relSigning.storeFile != null && relSigning.storeFile!!.exists()) {
                signingConfig = relSigning
            }
        }
    }

    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.activity:activity-ktx:1.9.2")
}
