package com.sentinelforge.common.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class SystemControllerTest {

    @Test
    void infoReturnsApplicationNameVersionAndStatus() throws Exception {
        MockMvc mockMvc = MockMvcBuilders
                .standaloneSetup(new SystemController("SentinelForge AI Security", "0.1.0"))
                .build();
        mockMvc.perform(get("/api/v1/system/info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("SentinelForge AI Security"))
                .andExpect(jsonPath("$.version").value("0.1.0"))
                .andExpect(jsonPath("$.status").value("UP"));
    }
}
