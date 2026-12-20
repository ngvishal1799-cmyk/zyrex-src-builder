from pathlib import Path


def create_cpp_sample(dest_dir: Path) -> None:
    """Create a realistic C++ Win32 + KeyAuth v1.2 sample project for instant testing."""
    src = dest_dir / "src"
    src.mkdir(parents=True, exist_ok=True)

    (dest_dir / "CMakeLists.txt").write_text(
        """cmake_minimum_required(VERSION 3.16)
project(SampleLoader LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
add_executable(SampleLoader
    src/main.cpp
    src/ui.cpp
)
""",
        encoding="utf-8",
    )

    (src / "keyauth.hpp").write_text(
        """#pragma once
#include <string>
#include <iostream>

namespace KeyAuth {
    class api {
    public:
        std::string name;
        std::string ownerid;
        std::string secret;
        std::string version;
        std::string url;

        api(std::string n, std::string o, std::string s, std::string v, std::string u)
            : name(n), ownerid(o), secret(s), version(v), url(u) {}

        bool init() {
            std::cout << "[KeyAuth] Initialized app: " << name << " (v" << version << ")\\n";
            return !name.empty() && !ownerid.empty();
        }
    };
}
""",
        encoding="utf-8",
    )

    (src / "ui.cpp").write_text(
        """#include <windows.h>
#include <string>

void ShowSplashAndLogin(const std::string& brand, const std::string& dev) {
    std::string title = brand + " | Login";
    SetConsoleTitleA(title.c_str());
}
""",
        encoding="utf-8",
    )

    (src / "main.cpp").write_text(
        """#include <windows.h>
#include <iostream>
#include "keyauth.hpp"

void ShowSplashAndLogin(const std::string& brand, const std::string& dev);

KeyAuth::api KeyAuthApp(
    "SampleApp",
    "0000000000",
    "00000000000000000000000000000000",
    "1.0",
    "https://keyauth.win/api/1.2/"
);

int main() {
    std::string appName = "SampleLoader";
    std::string developer = "SampleDev";
    ShowSplashAndLogin(appName, developer);
    std::cout << "=== " << appName << " ===" << std::endl;
    std::cout << "Developer: " << developer << std::endl;
    KeyAuthApp.init();
    return 0;
}
""",
        encoding="utf-8",
    )


def create_csharp_sample(dest_dir: Path) -> None:
    """Create a realistic C# .NET + KeyAuth sample project for instant testing."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    (dest_dir / "SampleCSharp.csproj").write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net9.0-windows</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <AssemblyName>SampleCSharp</AssemblyName>
    <Product>SampleCSharp</Product>
    <Company>SampleStudio</Company>
    <Authors>SampleDev</Authors>
    <Version>1.0.0.0</Version>
    <Description>Sample C# Client Loader</Description>
  </PropertyGroup>
</Project>
""",
        encoding="utf-8",
    )

    (dest_dir / "Program.cs").write_text(
        """using System;

namespace SampleLoader
{
    public class api
    {
        public string Name;
        public string OwnerId;
        public string Secret;
        public string Version;

        public api(string name, string ownerid, string secret, string version)
        {
            Name = name;
            OwnerId = ownerid;
            Secret = secret;
            Version = version;
        }
    }

    internal class Program
    {
        public static api KeyAuthApp = new api(
            name: "SampleApp",
            ownerid: "0000000000",
            secret: "00000000000000000000000000000000",
            version: "1.0"
        );

        static void Main(string[] args)
        {
            Console.Title = "SampleCSharp";
            Console.WriteLine("Welcome to SampleCSharp");
            Console.WriteLine($"KeyAuth App: {KeyAuthApp.Name} v{KeyAuthApp.Version}");
        }
    }
}
""",
        encoding="utf-8",
    )
