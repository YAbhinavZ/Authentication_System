import mongoose, { Schema } from "mongoose";
import { refreshToken } from "../controllers/auth.controller.js";
const sessionSchema = new mongoose.Schema({
    user: {
        type: mongoose.Schema.Types.ObjectId,
        ref : 'users',
        required : [true,"user is required"]
    },
    refreshTokenHash:{
        type : String,
        required:[true,"Refresh token is required "]
    },
    ip : {
        type : String,
        required : [true,"IP address is required"]
    },
    userAgent: {
        type : String,
        required:[true,"User agent is required"]
    },
     revoke:{
        type : Boolean,
        default : false
     }
},{timestamps:true})
export const sessionModel = mongoose.model("sessions",sessionSchema);
