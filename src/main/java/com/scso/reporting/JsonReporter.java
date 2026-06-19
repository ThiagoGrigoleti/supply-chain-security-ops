package com.scso.reporting;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import org.springframework.stereotype.Service;

@Service
public class JsonReporter {

    private final Gson gson = new GsonBuilder().setPrettyPrinting().create();

    public String render(Object value) {
        return gson.toJson(value);
    }
}
