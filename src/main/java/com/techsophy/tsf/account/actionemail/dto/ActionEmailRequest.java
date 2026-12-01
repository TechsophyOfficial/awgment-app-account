package com.techsophy.tsf.account.actionemail.dto;

/**
 * Strict empty request body contract for action-email endpoints ({@code UC-KC-05..07}).
 * Ensures unknown/mass-assignment JSON fields are rejected by Jackson strict deserialization.
 */
public record ActionEmailRequest() {
}
