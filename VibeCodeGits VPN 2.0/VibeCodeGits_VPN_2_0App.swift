//
//  VibeCodeGits_VPN_2_0App.swift
//  VibeCodeGits VPN 2.0
//
//  Created by Ali Sharifi Shalmani on 2026-05-01.
//

import SwiftUI

@main
struct VibeCodeGits_VPN_2_0App: App {
    @StateObject private var model = RelayAppModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .preferredColorScheme(.light)
        }
    }
}
